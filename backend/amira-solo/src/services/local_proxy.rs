//! "Send this website to a local app": a domain is served by proxying every
//! request to `http://127.0.0.1:<port>`, a service the panel did not start
//! (a docker compose or a systemd unit run by hand).
//!
//! The owner's choice is table `domain_local_proxies` (one row per domain).
//! The site itself is the same proxy site an app gets
//! (`nginx::create_proxy_server_block`, on both web servers: WebSocket
//! upgrade, long reads, the site's snippets, certificate and suspension
//! kept). `web_proxy_sites` follows as for every proxy site, and a switch of
//! web server reads this table first (`webserver::switch`).
//!
//! A domain has ONE of: an app, a panel container or compose stack, a load
//! balancer, a local proxy. Each side refuses the other ([`other_owner`],
//! [`refuse_if_set`]), so removing an app never removes this setting and
//! clearing it never removes theirs. While it is set, the writers that would
//! turn the site back into a files site keep the proxy instead
//! ([`port_for_site`] in `services::nginx`).
//!
//! The target host is always 127.0.0.1: there is no host field.

use std::collections::HashMap;
use std::sync::Mutex;

use serde::Serialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::{Config, PathsConfig};
use crate::error::AppError;
use crate::models::Domain;
use crate::services::{nginx, php, webserver};

/// The lowest port the owner may choose: below it are the system's services.
pub const MIN_PORT: i64 = 1024;

/// The panel's HTTPS port when `[panel] port` is not set (the installer's).
const DEFAULT_PANEL_PORT: u16 = 3080;

/// Ports this feature never sends a website to, with the reason, or `None`.
/// The lists are the ones the panel already has: its own ports from
/// solo.toml, the loopback-only services of the security checkup
/// (databases, mail filters, PowerDNS, the backend, code-server and the
/// panel's Docker range) and the panel's app range.
#[must_use]
pub fn port_refusal(port: i64, config: &Config) -> Option<String> {
    if !(MIN_PORT..=65535).contains(&port) {
        return Some("The port must be a number from 1024 to 65535.".to_owned());
    }
    let p = u16::try_from(port).ok()?;
    if p == config.server.port {
        return Some(format!("Port {p} is the panel's own backend."));
    }
    // 3080 when `[panel] port` is not in solo.toml: the installer's port,
    // which Nginx keeps listening on.
    if config.panel.port.unwrap_or(DEFAULT_PANEL_PORT) == p || config.web.miraserve.panel_port == Some(p) {
        return Some(format!("Port {p} is the panel's own HTTPS port."));
    }
    let (t_start, t_end) = config.terminal.as_ref().map_or((10000, 10999), |t| (t.port_range_start, t.port_range_end));
    if (t_start..=t_end).contains(&p) {
        return Some(format!("Ports {t_start}-{t_end} are for the panel's terminal and code editor sessions."));
    }
    // The panel's own database, also on a port other than 5432.
    if config.database.url.parse::<sqlx::postgres::PgConnectOptions>().is_ok_and(|o| o.get_port() == p) {
        return Some(format!("Port {p} is used by PostgreSQL (panel) on this server."));
    }
    let configured = [
        config.mysql.as_ref().map(|m| (m.port, "MySQL")),
        config.postgres_user.as_ref().map(|m| (m.port, "PostgreSQL (hosting)")),
        config.redis.as_ref().map(|r| (r.port, "Redis")),
        config.webmail.as_ref().map(|w| (w.sieve_port, "Dovecot ManageSieve")),
        config.webmail.as_ref().map(|w| (w.imap_port, "Dovecot IMAP")),
        config.webmail.as_ref().map(|w| (w.smtp_port, "Postfix submission")),
    ];
    if let Some((_, name)) = configured.into_iter().flatten().find(|(q, _)| *q == p) {
        return Some(format!("Port {p} is used by {name} on this server."));
    }
    if let Some((a, b, name, _)) = crate::services::security_checkup::checks::LOOPBACK_ONLY.iter().find(|(a, b, _, _)| (*a..=*b).contains(&p)) {
        return Some(if a == b {
            format!("Port {p} is used by {name} on this server.")
        } else {
            format!("Ports {a}-{b} are used by the panel ({name}).")
        });
    }
    // A code editor session's own HTTPS listener: its port + 1000
    // (services::terminal), the range the firewall check knows.
    let (e_start, e_end) = (t_start.saturating_add(1000), t_end.saturating_add(1000));
    let (c_start, c_end) = crate::services::security_checkup::checks::CODE_EDITOR_PORTS;
    if (e_start..=e_end).contains(&p) || (c_start..=c_end).contains(&p) {
        let (lo, hi) = if (e_start..=e_end).contains(&p) { (e_start, e_end) } else { (c_start, c_end) };
        return Some(format!("Ports {lo}-{hi} are for the panel's code editor sessions."));
    }
    let (a, b) = crate::services::apps::APP_PORTS;
    if (a..=b).contains(&i32::from(p)) {
        return Some(format!(
            "Ports {a}-{b} are given to the panel's own apps. To run an app on one of them, deploy it as an app on this domain instead."
        ));
    }
    None
}

/// What already serves the domain through a proxy: `(apps, containers,
/// compose stacks, load balancers)` the panel knows on it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Owners {
    pub apps: i64,
    pub containers: i64,
    pub stacks: i64,
    pub balancers: i64,
}

/// The refusal for a domain that already has an app, a container, a compose
/// stack or a load balancer. Pure.
#[must_use]
pub fn other_owner_text(domain: &str, o: Owners) -> Option<String> {
    let what = if o.apps > 0 {
        "an app"
    } else if o.containers > 0 {
        "a Docker container"
    } else if o.stacks > 0 {
        "a Docker Compose stack"
    } else if o.balancers > 0 {
        "a load balancer"
    } else {
        return None;
    };
    Some(format!(
        "{domain} is already served by {what} of the panel. Remove it first (or use that instead): a website goes to one app only."
    ))
}

/// The refusal for an app, container, compose stack or load balancer on a
/// domain that is sent to a local app. Pure.
#[must_use]
pub fn taken_text(domain: &str, port: u16) -> String {
    format!(
        "{domain} is sent to a local app on 127.0.0.1:{port} (domain page, \"Send this website to a local app\"). Turn that off first: a website goes to one app only."
    )
}

/// SQLSTATE 42P01: the table does not exist (the migration has not run).
fn missing_table(e: &sqlx::Error) -> bool {
    // 42703: a column a later migration added (clearing) is not there yet.
    matches!(e, sqlx::Error::Database(d) if matches!(d.code().as_deref(), Some("42P01" | "42703")))
}

const NOT_MIGRATED: &str =
    "The panel database is older than this build (table domain_local_proxies is missing): run the panel upgrade, which applies the migrations.";

/// The row of a domain.
#[derive(Debug, Clone, Default, sqlx::FromRow)]
struct Row {
    port: i32,
    spa_fallback: bool,
    /// `clear` began and has not finished (see [`clear`]).
    #[sqlx(default)]
    clearing: bool,
    /// The port before a change that is not active yet (see [`set`]).
    #[sqlx(default)]
    previous_port: Option<i32>,
    /// A `set` (also the first one) wrote this row and the web server does
    /// not serve it yet.
    #[sqlx(default)]
    activating: bool,
    /// Why the panel's recovery rolled a change back (shown in the status).
    #[sqlx(default)]
    recovery_note: Option<String>,
}

impl Row {
    /// One operation is under way: a clear, a change or a first enable
    /// (at most one, and nothing else meanwhile).
    fn pending(&self) -> bool {
        self.clearing || self.activating || self.previous_port.is_some()
    }
}

/// Refusal of a `set` / `clear` while another target is pending.
pub const PENDING_TEXT: &str = "An earlier change of this website's local proxy is still being applied; try again in a moment.";

async fn row_of(db: &PgPool, domain_id: Uuid) -> Result<Option<Row>, AppError> {
    match sqlx::query_as::<_, Row>("SELECT port, spa_fallback, clearing, previous_port, activating, recovery_note FROM domain_local_proxies WHERE domain_id = $1").bind(domain_id).fetch_optional(db).await {
        Ok(r) => Ok(r),
        Err(e) if missing_table(&e) => Err(AppError::Validation(NOT_MIGRATED.to_owned())),
        Err(e) => Err(e.into()),
    }
}

/// The port a domain is sent to, if it is. A database without the table
/// (not migrated yet) has none: the other writers keep working.
pub async fn port_of(db: &PgPool, domain_id: Uuid) -> Result<Option<u16>, AppError> {
    match row_of(db, domain_id).await {
        Ok(r) => Ok(r.and_then(|r| u16::try_from(r.port).ok())),
        Err(AppError::Validation(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `Err` (422) when the domain is sent to a local app: for the writers that
/// would put an app, a container, a compose stack or a load balancer on it.
pub async fn refuse_if_set(db: &PgPool, domain_id: Uuid) -> Result<(), AppError> {
    let Some(port) = port_of(db, domain_id).await? else { return Ok(()) };
    let domain: String = sqlx::query_scalar("SELECT domain FROM domains WHERE id = $1").bind(domain_id).fetch_optional(db).await?.unwrap_or_default();
    Err(AppError::Validation(taken_text(&domain, port)))
}

/// For a writer that puts an app, a container, a compose stack or a load
/// balancer on a domain: the domain's app lock (the one [`set`] and
/// [`clear`] hold), then the check that the domain is not sent to a local
/// app. Keep the returned lock until the row is written and the proxy site
/// applied, so the check and the INSERT are one step and the domain never
/// has two owners.
pub async fn claim_for_proxy(db: &PgPool, domain_id: Uuid) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, AppError> {
    let mut tx = try_claim(db, domain_id, false).await?;
    refuse_set_on(&mut tx, domain_id).await?;
    Ok(tx)
}

/// What a second change of a website at the same moment is told (409).
pub const WEBSITE_BUSY: &str = "Another change to this website is in progress; try again in a moment.";

/// What a change of a website's port is told while another one runs (409).
pub const PORTS_BUSY: &str = "Another change of the ports websites are sent to is in progress; try again in a moment.";

/// ONE transaction on ONE pooled connection holding the domain's app lock
/// (the one app starts, domain deletes and the MCP app deploys take) and,
/// with `ports`, [`PORT_CLAIMS_LOCK`]. Both are TRIED, never waited for: a
/// waiter would hold a pooled connection doing nothing, and enough of them
/// starve the pool. Taken: 409. The
/// domain must exist.
pub async fn try_claim(db: &PgPool, domain_id: Uuid, ports: bool) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, AppError> {
    // On the lock pool, as the panel's other lock holders (services::
    // maintenance): the holder's own work on
    // the panel's pool never waits behind the lock's connection.
    // Its own pool (services::maintenance::claim_pool): claims held across
    // slow work never take the lock pool's connections.
    let mut tx = crate::services::maintenance::claim_pool().unwrap_or(db).begin().await.map_err(claim_pool_error)?;
    let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1, hashtext($2::text))")
        .bind(crate::services::apps::DOMAIN_APPS_LOCK_NS)
        .bind(domain_id)
        .fetch_one(&mut *tx)
        .await?;
    if !got {
        return Err(AppError::Busy(WEBSITE_BUSY));
    }
    if ports {
        let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)").bind(PORT_CLAIMS_LOCK).fetch_one(&mut *tx).await?;
        if !got {
            return Err(AppError::Busy(PORTS_BUSY));
        }
    }
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM domains WHERE id = $1)").bind(domain_id).fetch_one(&mut *tx).await?;
    if !exists {
        return Err(AppError::NotFound);
    }
    Ok(tx)
}

/// A full claim pool is "busy, try again" (409), not a database failure.
fn claim_pool_error(e: sqlx::Error) -> AppError {
    match e {
        sqlx::Error::PoolTimedOut => AppError::Busy(CLAIMS_BUSY),
        other => other.into(),
    }
}

/// What a change is told while too many website changes run at once (409).
pub const CLAIMS_BUSY: &str = "Too many changes of websites are running at the same time; try again in a moment.";

/// [`refuse_if_set`] on the claim's own connection.
pub(crate) async fn refuse_set_on(conn: &mut sqlx::PgConnection, domain_id: Uuid) -> Result<(), AppError> {
    let r: Result<Option<(i32, String)>, sqlx::Error> =
        sqlx::query_as("SELECT lp.port, d.domain FROM domain_local_proxies lp JOIN domains d ON d.id = lp.domain_id WHERE lp.domain_id = $1")
            .bind(domain_id)
            .fetch_optional(&mut *conn)
            .await;
    match r {
        Ok(Some((port, domain))) => Err(AppError::Validation(taken_text(&domain, u16::try_from(port).unwrap_or(0)))),
        Ok(None) => Ok(()),
        Err(e) if missing_table(&e) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Advisory lock of the loopback ports a website may be sent to: a local
/// proxy's port and the host ports of the tenants' Compose stacks are
/// checked against each other and written under it.
const PORT_CLAIMS_LOCK: i64 = 4_829_373_001;

/// [`PORT_CLAIMS_LOCK`] alone in a transaction of its own (released when
/// dropped), TRIED: taken, 409 ([`PORTS_BUSY`]).
pub async fn hold_port_claims(db: &PgPool) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, AppError> {
    let mut tx = crate::services::maintenance::lock_pool().unwrap_or(db).begin().await?;
    let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)").bind(PORT_CLAIMS_LOCK).fetch_one(&mut *tx).await?;
    if !got {
        return Err(AppError::Busy(PORTS_BUSY));
    }
    Ok(tx)
}

/// Why `port` cannot be a local proxy's: an app, a panel Docker container
/// or a Compose stack of the panel (any account) publishes it — the website
/// would be served by that tenant's program. `None`: none does.
pub async fn port_published_by_panel(db: &PgPool, port: u16) -> Result<Option<String>, AppError> {
    let p = i32::from(port);
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT 'an app of the panel', (SELECT domain FROM domains WHERE id = a.domain_id) FROM apps a WHERE a.port = $1 AND a.status IS DISTINCT FROM 'deleted' \
         UNION ALL SELECT 'a Docker container of the panel', (SELECT domain FROM domains WHERE id = c.domain_id) FROM docker_containers c WHERE c.port = $1 AND c.status IS DISTINCT FROM 'deleted' \
         UNION ALL SELECT 'a Docker Compose stack of the panel', s.domain FROM compose_stacks s WHERE $1 = ANY(s.host_ports) \
         LIMIT 1",
    )
    .bind(p)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|(what, site)| published_text(port, &what, site.as_deref())))
}

/// The refusal of a port another program of the panel publishes. Pure.
#[must_use]
pub fn published_text(port: u16, what: &str, site: Option<&str>) -> String {
    let of = site.map(|s| format!(" (site {s})")).unwrap_or_default();
    format!("Port {port} is published by {what}{of}: the website would be served by that program. Choose another port.")
}

/// For a Compose deploy, under [`hold_port_claims`]: refused when a host
/// port is one this feature never uses ([`port_refusal`]) or one a website
/// is sent to (then any visitor of that website would reach the stack).
pub async fn refuse_compose_ports(conn: &mut sqlx::PgConnection, config: &Config, ports: &[i32]) -> Result<(), AppError> {
    for &port in ports {
        if let Some(why) = port_refusal(i64::from(port), config) {
            return Err(AppError::Validation(format!("host port {port}: {why}")));
        }
        // The website is not named: it may be another account's.
        let taken: Result<Option<i32>, sqlx::Error> = sqlx::query_scalar(
            "SELECT 1 FROM domain_local_proxies lp WHERE lp.port = $1 OR lp.previous_port = $1 LIMIT 1",
        )
        .bind(port)
        .fetch_optional(&mut *conn)
        .await;
        match taken {
            Ok(Some(_)) => {
                return Err(AppError::Validation(format!(
                    "host port {port} is the port a website on this server is sent to (\"Send this website to a local app\"): choose another host port"
                )));
            }
            Ok(None) => {}
            Err(e) if missing_table(&e) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// For a Compose deploy, under the port claims: a host port the stack did
/// not have yet is refused when another stack (any account) has it in its
/// row, or when a program of another user listens on it on loopback
/// (a port in the row is one the tenant's load balancer may be sent to, so
/// it must be the stack's own). The
/// stack's own ports (in its row) are not checked again: their listener is
/// root's docker-proxy.
pub async fn refuse_taken_compose_ports(conn: &mut sqlx::PgConnection, project_name: &str, system_user: &str, new_ports: &[i32]) -> Result<(), AppError> {
    for &port in new_ports {
        let other: Option<String> = sqlx::query_scalar("SELECT project_name FROM compose_stacks WHERE $1 = ANY(host_ports) AND project_name <> $2 LIMIT 1")
            .bind(port)
            .bind(project_name)
            .fetch_optional(&mut *conn)
            .await?;
        if other.is_some() {
            return Err(AppError::Validation(format!("host port {port} is published by another Docker Compose stack on this server: choose another host port")));
        }
        let Ok(p) = u16::try_from(port) else { continue };
        if let Some(why) = compose_listener_refusal(p, &loopback_listeners(p).await, system_user) {
            return Err(AppError::Validation(why));
        }
    }
    Ok(())
}

/// The refusal of a new Compose host port another user's program listens
/// on (root and system users included: an admin's service, another stack's
/// docker-proxy); the stack's own account's program is not refused. Pure.
#[must_use]
pub fn compose_listener_refusal(port: u16, listeners: &[String], own: &str) -> Option<String> {
    listeners
        .iter()
        .any(|u| u != own)
        .then(|| format!("host port {port} is already in use on this server by a program of another user: choose another host port"))
}

/// Whether anything listens on loopback `port` now; `None` when the panel
/// cannot tell (`/proc/net/tcp` unreadable).
pub async fn listening_now(port: u16) -> Option<bool> {
    let mut any = false;
    let mut read = false;
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(text) = tokio::fs::read_to_string(f).await {
            read = true;
            any |= !loopback_listener_uids(&text, port).is_empty();
        }
    }
    read.then_some(any)
}

/// What the panel already serves on the domain through a proxy.
pub async fn owners(db: &PgPool, domain_id: Uuid) -> Result<Owners, AppError> {
    let (apps, containers, stacks, balancers): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM apps WHERE domain_id = $1 AND status IS DISTINCT FROM 'deleted'), \
                (SELECT COUNT(*) FROM docker_containers WHERE domain_id = $1 AND status IS DISTINCT FROM 'deleted'), \
                (SELECT COUNT(*) FROM compose_stacks WHERE domain_id = $1), \
                (SELECT COUNT(*) FROM load_balancers WHERE domain_id = $1 AND status IS DISTINCT FROM 'deleted')",
    )
    .bind(domain_id)
    .fetch_one(db)
    .await?;
    Ok(Owners { apps, containers, stacks, balancers })
}

/// The refusal when the domain already has another owner, or `None`.
pub async fn other_owner(db: &PgPool, domain: &Domain) -> Result<Option<String>, AppError> {
    Ok(other_owner_text(&domain.domain, owners(db, domain.id).await?))
}

// ── For the web server writers ─────────────────────────────────────────

/// The port the owner sent `domain` to, from the panel's database. `None`:
/// not sent (also without a database, as in unit tests, or before the
/// migration). A query that fails is an error: the writers must not guess
/// ("could not read" is not "not sent").
pub async fn port_for_site(domain: &str) -> Result<Option<u16>, AppError> {
    // The row's TARGET (also while it is pending): the last guard of
    // `create_proxy_server_block`, which `set` itself writes the target with.
    let Some(db) = webserver::panel_db() else { return Ok(None) };
    let r: Result<Option<(Option<i32>, Option<bool>, Option<String>, Option<String>, Option<bool>)>, sqlx::Error> = sqlx::query_as(
        "SELECT lp.port, d.ssl_enabled, d.ssl_cert_path, d.ssl_key_path, d.force_https FROM domain_local_proxies lp JOIN domains d ON d.id = lp.domain_id WHERE d.domain = $1 AND NOT lp.clearing",
    )
    .bind(domain.to_ascii_lowercase())
    .fetch_optional(db)
    .await;
    Ok(stored_from(domain, r)?.map(|s| s.port))
}

/// What the database says about a site sent to a local app, for a writer
/// that rewrites the site from nothing (`nginx::regenerate_server_block`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredLocalProxy {
    pub port: u16,
    /// The domain's certificate (`domains.ssl_*`, when SSL is on).
    pub cert: Option<String>,
    pub key: Option<String>,
    pub force_https: bool,
}

/// What a writer that rewrites the site from nothing
/// (`nginx::regenerate_server_block`: a certificate, a repair, a domain
/// edit) must write: the CONFIRMED serving state, never a pending target
/// (every activation runs its checks first). While a change is pending that
/// is the port before it; while
/// a first enable is pending, the files site (`None`). A row the recovery
/// rolled back (`recovery_note`) is on its own port, the one the checks
/// accepted (its previous_port is the refused one).
pub async fn stored_for_site(domain: &str) -> Result<Option<StoredLocalProxy>, AppError> {
    let Some(db) = webserver::panel_db() else { return Ok(None) };
    let r: Result<Option<(Option<i32>, Option<bool>, Option<String>, Option<String>, Option<bool>)>, sqlx::Error> = sqlx::query_as(
        "SELECT CASE WHEN lp.recovery_note IS NOT NULL THEN lp.port WHEN lp.previous_port IS NOT NULL THEN lp.previous_port WHEN lp.activating THEN NULL ELSE lp.port END, d.ssl_enabled, d.ssl_cert_path, d.ssl_key_path, d.force_https FROM domain_local_proxies lp JOIN domains d ON d.id = lp.domain_id WHERE d.domain = $1 AND NOT lp.clearing",
    )
    .bind(domain.to_ascii_lowercase())
    .fetch_optional(db)
    .await;
    stored_from(domain, r)
}

/// [`stored_for_site`]'s answer from its query's. Pure.
fn stored_from(
    domain: &str,
    r: Result<Option<(Option<i32>, Option<bool>, Option<String>, Option<String>, Option<bool>)>, sqlx::Error>,
) -> Result<Option<StoredLocalProxy>, AppError> {
    match r {
        Ok(Some((None, ..))) => Ok(None),
        Ok(Some((Some(port), ssl, cert, key, force))) => {
            let port = u16::try_from(port).map_err(|_| AppError::Internal(format!("the local proxy port of {domain} is out of range")))?;
            let (cert, key) = match (ssl, cert, key) {
                (Some(true), Some(c), Some(k)) => (Some(c), Some(k)),
                _ => (None, None),
            };
            Ok(Some(StoredLocalProxy { port, cert, key, force_https: force.unwrap_or(true) }))
        }
        Ok(None) => Ok(None),
        Err(e) if missing_table(&e) => Ok(None),
        Err(e) => {
            tracing::warn!(domain, error = %e, "could not read whether the site is sent to a local app");
            Err(AppError::Unavailable(format!(
                "Whether {domain} is sent to a local app could not be read from the panel's database, so its web server configuration was not written. Try again in a moment."
            )))
        }
    }
}

/// A change of a domain's local proxy that is running: its port BEFORE the
/// change. The root helper only takes a site file whose `proxy_pass` names a
/// port of the site; while the row already says the new port, an undo that
/// writes the old file back needs the old port too.
static IN_FLIGHT: Mutex<Option<HashMap<String, u16>>> = Mutex::new(None);

struct InFlight(String);

impl InFlight {
    fn hold(domain: &str, old: Option<u16>) -> Self {
        let key = domain.to_ascii_lowercase();
        if let Some(port) = old {
            let mut map = IN_FLIGHT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            map.get_or_insert_with(HashMap::new).insert(key.clone(), port);
        }
        Self(key)
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let mut map = IN_FLIGHT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(m) = map.as_mut() {
            m.remove(&self.0);
        }
    }
}

/// The local-proxy ports a site's own file may name (for the root helper's
/// `config-put`): the stored one and, during a change, the one before it.
pub async fn ports_for_site_file(db: &PgPool, site_id: Uuid, domain: &str) -> Vec<i32> {
    let mut out = Vec::new();
    match sqlx::query_as::<_, (i32, Option<i32>)>("SELECT port, previous_port FROM domain_local_proxies WHERE domain_id = $1").bind(site_id).fetch_optional(db).await {
        Ok(Some((p, prev))) => {
            out.push(p);
            out.extend(prev);
        }
        Ok(None) => {}
        Err(e) if missing_table(&e) => {}
        Err(e) => tracing::warn!(domain, error = %e, "could not read the site's local proxy port"),
    }
    let map = IN_FLIGHT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(p) = map.as_ref().and_then(|m| m.get(&domain.to_ascii_lowercase())) {
        out.push(i32::from(*p));
    }
    out
}

// ── Status, set, clear ─────────────────────────────────────────────────

/// What the domain page and the MCP tool show.
#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub domain: String,
    pub enabled: bool,
    pub port: Option<u16>,
    /// `http://127.0.0.1:<port>` when enabled.
    pub target: Option<String>,
    /// Whether something listens on the port now (when enabled).
    pub listening: Option<bool>,
    pub web_server: &'static str,
    /// Why turning it on would be refused now (another app of the panel
    /// serves the domain), or `None`.
    pub blocked_by: Option<String>,
    pub warnings: Vec<String>,
    /// Nginx files of this site the panel did not write (still loaded).
    pub hand_written_files: Vec<String>,
    /// What visitors get now, in plain words.
    pub what_visitors_get: String,
    /// `clear` began and did not finish (a crash, or the web server refused
    /// the files site): the port stays claimed; turn it off again.
    pub clearing: bool,
    /// Set by `set` / `clear`: whether anything changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
}

/// The address visitors use. Pure.
fn site_url(d: &Domain) -> String {
    format!("{}://{}", if d.ssl_enabled == Some(true) { "https" } else { "http" }, d.domain)
}

fn docroot_of(d: &Domain, user: Option<&str>, paths: &PathsConfig) -> String {
    d.document_root.clone().unwrap_or_else(|| format!("{}/{}/public_html/{}", paths.home_base, user.unwrap_or("<user>"), d.domain))
}

/// The warning for a port nothing listens on. Pure.
#[must_use]
pub fn not_listening_text(port: u16) -> String {
    format!(
        "Nothing listens on port {port} on this server now. Visitors get an error page (502 Bad Gateway) until the app there starts. The setting is kept. \
         Until your app runs, any program on this server can open port {port} — also one of another hosting account — and would then get this website's visitors (with their cookies): start your app first, or keep it running."
    )
}

/// The LISTEN sockets of `/proc/net/tcp` or `/proc/net/tcp6` text on
/// `port` that take connections to 127.0.0.1 (bound to 127.0.0.1, to
/// 0.0.0.0, to `::` or to `::ffff:127.0.0.1`), with the uid that opened
/// each. The file is readable by every user, with the uid of every socket
/// (not its process). Pure.
#[must_use]
pub fn loopback_listener_uids(text: &str, port: u16) -> Vec<u32> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 || f[3] != "0A" {
            continue;
        }
        let Some((addr, p)) = f[1].rsplit_once(':') else { continue };
        if u16::from_str_radix(p, 16).ok() != Some(port) {
            continue;
        }
        // `::1` too — Nginx connects a `localhost` backend to
        // [::1] where /etc/hosts says so, and a program may listen there only
        // (Node's `listen(P, 'localhost')`, Vite).
        let takes_loopback = matches!(
            addr,
            "0100007F" | "00000000" | "00000000000000000000000000000000" | "0000000000000000FFFF00000100007F" | "00000000000000000000000001000000"
        );
        if let (true, Ok(uid)) = (takes_loopback, f[7].parse::<u32>()) {
            if !out.contains(&uid) {
                out.push(uid);
            }
        }
    }
    out
}

/// The user names of `/etc/passwd` text for these uids. Pure.
#[must_use]
pub fn user_names(passwd: &str, uids: &[u32]) -> Vec<String> {
    passwd
        .lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let uid: u32 = f.nth(1)?.parse().ok()?;
            uids.contains(&uid).then(|| name.to_owned())
        })
        .collect()
}

/// The refusal for a port another hosting account's program listens on,
/// or `None` (nobody, the domain's own account, root or a system user).
/// `accounts`: the panel's hosting accounts' system users. Pure.
#[must_use]
pub fn listener_refusal(port: u16, listeners: &[String], own: Option<&str>, accounts: &[String]) -> Option<String> {
    let other = listeners.iter().find(|u| accounts.contains(u) && Some(u.as_str()) != own)?;
    Some(format!(
        "Port {port} is listened on by a program of the hosting account {other}, not of this website's account: its visitors would reach that program. Choose another port, or stop that program."
    ))
}

/// Who listens on `port` now, as far as the panel can see without root
/// (`/proc/net/tcp*` and `/etc/passwd`): the user names. Empty when the
/// files cannot be read.
async fn loopback_listeners(port: u16) -> Vec<String> {
    let mut uids = Vec::new();
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(text) = tokio::fs::read_to_string(f).await {
            for u in loopback_listener_uids(&text, port) {
                if !uids.contains(&u) {
                    uids.push(u);
                }
            }
        }
    }
    if uids.is_empty() {
        return Vec::new();
    }
    let passwd = tokio::fs::read_to_string("/etc/passwd").await.unwrap_or_default();
    listener_names(&passwd, &uids)
}

/// [`user_names`], and `uid N` for a uid without a name (such a
/// listener counts as another user's too). Pure.
fn listener_names(passwd: &str, uids: &[u32]) -> Vec<String> {
    uids.iter()
        .map(|u| user_names(passwd, std::slice::from_ref(u)).into_iter().next().unwrap_or_else(|| format!("uid {u}")))
        .collect()
}

/// [`listener_refusal`] for this domain and port, from the server now.
async fn foreign_listener(db: &PgPool, d: &Domain, port: u16) -> Result<Option<String>, AppError> {
    let listeners = loopback_listeners(port).await;
    if listeners.is_empty() {
        return Ok(None);
    }
    let accounts: Vec<String> = sqlx::query_scalar("SELECT system_username FROM accounts WHERE system_username IS NOT NULL").fetch_all(db).await?;
    let (own, _) = account_of(db, d).await?;
    Ok(listener_refusal(port, &listeners, own.as_deref(), &accounts))
}

/// What visitors get when the domain is sent to `port`. Pure.
#[must_use]
pub fn visitors_with_proxy(url: &str, port: u16, listening: bool, suspended: bool) -> String {
    let mut s = format!(
        "Visitors of {url} get the answers of the app on http://127.0.0.1:{port} for every address, WebSocket connections included. The website's files are not served while this is on (they stay on disk). The certificate and the redirects of the domain are kept."
    );
    if !listening {
        s.push_str(&format!(" Nothing listens on port {port} now: visitors get an error page (502 Bad Gateway) until the app starts."));
    }
    if suspended {
        s.push_str(" The account is suspended: visitors keep getting the 'suspended' page until it is unsuspended.");
    }
    s
}

/// What visitors get from the files site. Pure.
#[must_use]
pub fn visitors_with_files(url: &str, docroot: &str, php_version: &str, was_port: Option<u16>, suspended: bool) -> String {
    let mut s = format!("Visitors of {url} get the website's files from {docroot} (PHP {php_version}), with the domain's certificate and redirects.");
    if let Some(port) = was_port {
        s.push_str(&format!(" The app on 127.0.0.1:{port} keeps running; it is no longer reachable through this website."));
    }
    if suspended {
        s.push_str(" The account is suspended: visitors keep getting the 'suspended' page until it is unsuspended.");
    }
    s
}

async fn is_listening(port: u16) -> bool {
    crate::services::apps::listening_now().await.contains(&i32::from(port))
}

async fn account_of(db: &PgPool, d: &Domain) -> Result<(Option<String>, bool), AppError> {
    let (user, status): (Option<String>, String) = sqlx::query_as("SELECT system_username, status FROM accounts WHERE id = $1").bind(d.account_id).fetch_one(db).await?;
    Ok((user, status == "suspended"))
}

/// Nginx files of this site no panel writer made (empty on MiraServe).
async fn hand_written(paths: &PathsConfig, db: &PgPool, domain: &str) -> Vec<String> {
    if webserver::is_miraserve() {
        return Vec::new();
    }
    let prefix = format!("{domain}: ");
    match webserver::foreign::list(paths, db).await {
        Ok(lines) => lines.into_iter().filter(|l| l.starts_with(&prefix)).collect(),
        Err(e) => vec![format!("{domain}: the site's Nginx folder could not be checked ({e})")],
    }
}

/// The domain's local proxy now.
pub async fn status(db: &PgPool, config: &Config, d: &Domain) -> Result<Status, AppError> {
    let row = row_of(db, d.id).await?;
    let clearing = row.as_ref().is_some_and(|r| r.clearing);
    let port = row.as_ref().and_then(|r| u16::try_from(r.port).ok());
    let (user, suspended) = account_of(db, d).await?;
    let listening = match port {
        Some(p) => Some(is_listening(p).await),
        None => None,
    };
    let blocked_by = if port.is_none() { other_owner(db, d).await? } else { None };
    let mut warnings = Vec::new();
    if clearing {
        warnings.push(CLEARING_TEXT.to_owned());
    } else if row.as_ref().is_some_and(Row::pending) {
        warnings.push("A change of this setting is being applied; the panel finishes it (or puts the earlier state back) by itself.".to_owned());
    }
    if let Some(note) = row.as_ref().and_then(|r| r.recovery_note.clone()) {
        warnings.push(note);
    }
    if let (Some(p), Some(false)) = (port, listening) {
        warnings.push(not_listening_text(p));
    }
    // A program of another hosting account
    // took the port (the owner's service stopped, or never ran).
    if let Some(p) = port {
        if let Some(why) = foreign_listener(db, d, p).await? {
            warnings.push(format!("{why} (This website is sent there now.)"));
        }
    }
    let hand_written_files = hand_written(&config.paths, db, &d.domain).await;
    let url = site_url(d);
    let what = match port {
        Some(p) => visitors_with_proxy(&url, p, listening.unwrap_or(false), suspended),
        None => visitors_with_files(&url, &docroot_of(d, user.as_deref(), &config.paths), d.php_version.as_deref().unwrap_or("8.3"), None, suspended),
    };
    Ok(Status {
        domain: d.domain.clone(),
        enabled: port.is_some(),
        port,
        target: port.map(|p| format!("http://127.0.0.1:{p}")),
        listening,
        web_server: webserver::label(),
        blocked_by,
        warnings,
        hand_written_files,
        what_visitors_get: what,
        clearing,
        changed: None,
    })
}

/// A local proxy being turned off that did not finish.
pub const CLEARING_TEXT: &str = "Being cleared: turning this setting off began and did not finish (the panel stopped, or the web server refused the website's files site). The port stays reserved for this website. Run clear (turn it off) again to finish.";

/// The preview of `set`, after the same checks `set` makes (a call that
/// would be refused is refused here too).
pub async fn preview_set(db: &PgPool, config: &Config, d: &Domain, port: i64) -> Result<Status, AppError> {
    let port = checked_port(port, config)?;
    if let Some(why) = activation_refusal(db, d, port).await? {
        return Err(AppError::Validation(why));
    }
    let mut st = status(db, config, d).await?;
    let (_, suspended) = account_of(db, d).await?;
    let listening = is_listening(port).await;
    st.what_visitors_get = visitors_with_proxy(&site_url(d), port, listening, suspended);
    st.warnings = if listening { Vec::new() } else { vec![not_listening_text(port)] };
    Ok(st)
}

/// The preview of `clear`.
pub async fn preview_clear(db: &PgPool, config: &Config, d: &Domain) -> Result<Status, AppError> {
    let mut st = status(db, config, d).await?;
    let (user, suspended) = account_of(db, d).await?;
    st.what_visitors_get = visitors_with_files(&site_url(d), &docroot_of(d, user.as_deref(), &config.paths), d.php_version.as_deref().unwrap_or("8.3"), st.port, suspended);
    Ok(st)
}

fn checked_port(port: i64, config: &Config) -> Result<u16, AppError> {
    if let Some(why) = port_refusal(port, config) {
        return Err(AppError::Validation(why));
    }
    u16::try_from(port).map_err(|_| AppError::Validation("The port must be a number from 1024 to 65535.".to_owned()))
}

/// A site's Nginx files a change may write, for the undo of `config_txn`
/// (`nginx::site_txn_files`).
async fn site_files(paths: &PathsConfig, domain: &str) -> Vec<String> {
    nginx::site_txn_files(paths, domain).await
}

fn cert_of(d: &Domain) -> (Option<&str>, Option<&str>) {
    match (d.ssl_enabled, d.ssl_cert_path.as_deref(), d.ssl_key_path.as_deref()) {
        (Some(true), Some(c), Some(k)) => (Some(c), Some(k)),
        _ => (None, None),
    }
}

/// Write the proxy site, checked by the web server, undone on a refusal
/// (Nginx: `config_txn`; MiraServe: the record is checked before it is
/// saved, then the configuration is activated and the site's presence in it
/// checked).
async fn apply_proxy(paths: &PathsConfig, d: &Domain, port: u16) -> Result<(), AppError> {
    let (cert, key) = cert_of(d);
    if webserver::is_miraserve() {
        nginx::create_proxy_server_block(paths, &d.domain, port, cert, key).await?;
        webserver::miraserve::set_force_https(&d.domain, d.force_https.unwrap_or(true)).await?;
        return crate::services::web_apply::reactivate(&d.domain).await;
    }
    let touched = site_files(paths, &d.domain).await;
    nginx::config_txn_activated(&touched, || nginx::create_proxy_server_block(paths, &d.domain, port, cert, key)).await
}

/// Write the domain as a files site again from the database: PHP version,
/// document root, PHP settings, certificate, HTTPS redirect, and (MiraServe,
/// whose record a proxy emptied of them) error pages, the index.php rules of
/// installed apps, .htaccess rules and the single-page-app fallback. On
/// Nginx the site's snippet files (redirects, error pages, hotlink, guard,
/// ...) stayed in place and are included again. A suspended site stays
/// suspended on both.
/// The fallback noted from Nginx's `spa.conf`: on only when it is the
/// panel's own text (a file changed by hand stays on disk and is not the
/// panel's to write again). Pure.
fn spa_on_nginx(state: Result<bool, String>) -> bool {
    matches!(state, Ok(true))
}

/// Whether `clear` on Nginx writes `spa.conf`: the fallback was on, and the
/// file is not there as the panel's text (a site that had it on MiraServe,
/// or whose file went away). A file changed by hand is left alone. Pure.
fn spa_conf_to_write(spa: bool, state: &Result<bool, String>) -> bool {
    spa && matches!(state, Ok(false))
}

async fn restore_files(db: &PgPool, paths: &PathsConfig, d: &Domain, spa: bool) -> Result<(), AppError> {
    let (user, _) = account_of(db, d).await?;
    let user = user.ok_or_else(|| AppError::Validation("The account has no system user: the website cannot be written.".to_owned()))?;
    let php_version = d.php_version.clone().unwrap_or_else(|| "8.3".to_owned());
    let docroot = docroot_of(d, Some(&user), paths);
    let settings = php::get_php_settings(db, d.id, d.account_id).await?;
    let params = php::build_php_value_param_for(&settings, Some(&user));
    let (cert, key) = cert_of(d);
    if !webserver::is_miraserve() {
        use crate::services::deploy_upload as upload;
        let mut touched = site_files(paths, &d.domain).await;
        let write_spa = spa_conf_to_write(spa, &upload::nginx_spa_state(paths, &d.domain).await);
        if write_spa {
            // In the transaction: undone (removed) when Nginx refuses.
            touched.push(upload::spa_conf_path(paths, &d.domain));
        }
        let domain = d.domain.as_str();
        return nginx::config_txn_activated(&touched, || async move {
            nginx::regenerate_server_block(paths, domain, &user, &php_version, Some(&docroot), cert, key, Some(&params)).await?;
            if write_spa {
                upload::write_spa_conf_unchecked(paths, domain).await?;
            }
            Ok(())
        })
        .await;
    }
    use webserver::miraserve;
    nginx::regenerate_server_block(paths, &d.domain, &user, &php_version, Some(&docroot), cert, key, Some(&params)).await?;
    miraserve::set_force_https(&d.domain, d.force_https.unwrap_or(true)).await?;
    if !params.trim().is_empty() {
        php::write_site_ini(&d.domain, &docroot, &php_version, &params).await?;
    }
    crate::services::error_pages::sync_error_pages(db, d.id, d.account_id, paths, &d.domain).await?;
    let rules = webserver::stored_rewrites(db, &d.domain).await?;
    let extras = webserver::stored_extras(db, &d.domain).await?;
    if !extras.is_empty() {
        miraserve::set_imported(&d.domain, rules, extras.headers, extras.access).await?;
    } else if !rules.is_empty() {
        miraserve::set_rewrites(&d.domain, rules).await?;
    }
    if spa {
        miraserve::set_spa(&d.domain, true).await?;
    }
    crate::services::front_controller::reconcile(db, paths).await?;
    crate::services::web_apply::reactivate(&d.domain).await
}

/// Settle every pending row: at the panel's start and
/// then every minute. Each round reads the pending rows again (a database
/// error only skips that round) and gives every site ONE attempt, so a site
/// that keeps failing never holds the others up; a transient failure waits
/// for the next round.
pub async fn recovery_loop(db: PgPool, config: Config) {
    loop {
        finish_interrupted_clears(&db, &config).await;
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
}

/// One round of [`recovery_loop`]: the number of sites settled.
pub async fn finish_interrupted_clears(db: &PgPool, config: &Config) -> usize {
    let ids: Vec<Uuid> = match sqlx::query_scalar("SELECT domain_id FROM domain_local_proxies WHERE clearing OR activating OR previous_port IS NOT NULL ORDER BY updated_at").fetch_all(db).await {
        Ok(ids) => ids,
        Err(e) if missing_table(&e) => return 0,
        Err(e) => {
            tracing::warn!(error = %e, "could not read the pending local-proxy changes (tried again in a minute)");
            return 0;
        }
    };
    let mut done = 0;
    for id in ids {
        match finish_once(db, config, id).await {
            Ok(true) => done += 1,
            Ok(false) => {}
            Err(e) if transient(&e) => tracing::info!(domain_id = %id, error = %e, "a pending local-proxy change: tried again in a minute"),
            Err(e) => tracing::warn!(domain_id = %id, error = %e, "a pending local-proxy change could not be settled (tried again in a minute)"),
        }
    }
    done
}

/// The row's state as [`Observed`].
fn observed(r: &Row) -> Observed {
    (r.port, r.clearing, r.previous_port, r.activating)
}

/// Settle the pending operation of domain `id` as observed now, through
/// [`clear`] / [`set`] themselves (only while the row is still in that state,
/// checked under their locks). `set` runs every current check (another owner
/// of the domain, a port the panel publishes, another account's listener)
/// right before it activates the target; when one now refuses, the change is
/// rolled back to the state before it ([`roll_back`]). `Ok(false)`: nothing
/// (left) to do.
async fn finish_once(db: &PgPool, config: &Config, id: Uuid) -> Result<bool, AppError> {
    let Some(row) = row_of(db, id).await? else { return Ok(false) };
    if !row.pending() {
        return Ok(false);
    }
    if !nginx::is_running().await {
        return Err(AppError::Unavailable("the web server is not running yet".to_owned()));
    }
    let d = crate::services::domains::get_domain(db, id).await?;
    let st = if row.clearing {
        clear_expect(db, config, &d, Some(observed(&row))).await?
    } else {
        match set_expect_at(db, config, &d, i64::from(row.port), Some(observed(&row))).await {
            Ok(st) => st,
            // The web server refused the configuration: not a reason
            // to give the change up; the next round tries it again.
            Err(f) if f.applying => return Err(f.error),
            Err(f) if transient(&f.error) => return Err(f.error),
            Err(f) => return roll_back(db, config, &d, &row, &f.error.to_string()).await.map(|()| true),
        }
    };
    tracing::info!(domain = %d.domain, clearing = row.clearing, changed = ?st.changed, "a pending local-proxy change: finished");
    Ok(true)
}

/// A pending change whose target the checks now refuse: back to what the
/// website served before it — the previous port (the vhost never left it
/// for good), or the files site for a first enable — with the reason noted.
async fn roll_back(db: &PgPool, config: &Config, d: &Domain, seen: &Row, why: &str) -> Result<(), AppError> {
    let paths = &config.paths;
    let _claim = try_claim(db, d.id, true).await?;
    let _domain = crate::services::web_apply::domain_lock_db(d.id).await?;
    let Some(row) = row_of(db, d.id).await?.filter(|r| observed(r) == observed(seen)) else { return Ok(()) };
    // Another owner on the domain: its site is not
    // ours to write. The setting goes, the site is left, the admin is told.
    if let Some(other) = other_owner(db, d).await? {
        store(db, d.id, None).await?;
        let msg = format!("{}: the pending local proxy change to port {} was dropped and the website left as it is: {other}", d.domain, row.port);
        tracing::warn!(domain = %d.domain, %msg, "a pending local-proxy change was dropped");
        let _ = sqlx::query("INSERT INTO alerts (alert_type, severity, message, metadata) VALUES ('local_proxy', 'warning', $1, $2)")
            .bind(&msg)
            .bind(serde_json::json!({ "domain": d.domain, "port": row.port }))
            .execute(db)
            .await;
        return Ok(());
    }
    let note = format!("The panel put this setting back: the change to port {} could not be finished ({why}).", row.port);
    tracing::warn!(domain = %d.domain, %note, "a pending local-proxy change was rolled back");
    // The port before is activated again only when it is still safe (the
    // same checks as `set`); else the site goes to its files.
    let before = match row.previous_port.and_then(|p| u16::try_from(p).ok()) {
        Some(p) => match activation_refusal(db, d, p).await? {
            None => Some(p),
            Some(unsafe_now) => {
                tracing::warn!(domain = %d.domain, port = p, why = %unsafe_now, "the port before is not safe any more: the website goes to its files");
                None
            }
        },
        None => None,
    };
    match before {
        Some(before) => {
            // Itself a change (back to the earlier port), pending until the
            // web server serves it: the abandoned port stays claimed until
            // then, and the site writer sees the row's own port.
            store(db, d.id, Some(&Row { port: i32::from(before), spa_fallback: row.spa_fallback, clearing: false, previous_port: Some(row.port), activating: true, recovery_note: Some(note) })).await?;
            apply_proxy(paths, d, before).await?;
            activated(db, d.id).await?;
            webserver::record_site_kind(&d.domain, Some(before)).await;
        }
        None => {
            // A first enable, or a port before that is not safe any more.
            mark_clearing(db, d.id).await?;
            restore_files(db, paths, d, row.spa_fallback).await?;
            store(db, d.id, None).await?;
            webserver::record_site_kind(&d.domain, None).await;
            let _ = sqlx::query("INSERT INTO alerts (alert_type, severity, message, metadata) VALUES ('local_proxy', 'warning', $1, $2)")
                .bind(format!("{}: {note}", d.domain))
                .bind(serde_json::json!({ "domain": d.domain, "port": row.port }))
                .execute(db)
                .await;
        }
    }
    Ok(())
}

/// Why the website must not be sent to `port` now (the
/// ONE set of checks every activation runs — `set`, its retry by the
/// recovery, and a rollback to the port before): another owner of the
/// domain, a port the panel publishes, another hosting account's program
/// listening there.
async fn activation_refusal(db: &PgPool, d: &Domain, port: u16) -> Result<Option<String>, AppError> {
    if let Some(why) = other_owner(db, d).await? {
        return Ok(Some(why));
    }
    if let Some(why) = port_published_by_panel(db, port).await? {
        return Ok(Some(why));
    }
    // Seen from /proc/net, so only while it listens.
    foreign_listener(db, d, port).await
}

/// Whether a failure of [`finish_once`] may pass by itself. Pure.
fn transient(e: &AppError) -> bool {
    match e {
        // Locked: the domain's lock, held by a switch or a deploy.
        AppError::Unavailable(_) | AppError::Database(_) | AppError::Locked(_) | AppError::Busy(_) => true,
        AppError::Conflict(m) => m == PENDING_TEXT || m.contains(CLEARING_TEXT),
        _ => false,
    }
}

/// A port change is active: the port before it is no longer claimed.
async fn activated(db: &PgPool, domain_id: Uuid) -> Result<(), AppError> {
    sqlx::query("UPDATE domain_local_proxies SET previous_port = NULL, activating = FALSE, updated_at = NOW() WHERE domain_id = $1").bind(domain_id).execute(db).await?;
    Ok(())
}

// Tests: a crash of `set` after the new site was activated, before the
// previous port was let go.
#[cfg(test)]
pub(crate) static SET_CRASH: std::sync::Mutex<bool> = std::sync::Mutex::new(false);

fn set_step_done() -> Result<(), AppError> {
    #[cfg(test)]
    if *SET_CRASH.lock().unwrap() {
        return Err(AppError::Internal("test: crashed before the change was marked active".to_owned()));
    }
    Ok(())
}

/// Step 1 of [`clear`] (persisted).
async fn mark_clearing(db: &PgPool, domain_id: Uuid) -> Result<(), AppError> {
    match sqlx::query("UPDATE domain_local_proxies SET clearing = TRUE, updated_at = NOW() WHERE domain_id = $1").bind(domain_id).execute(db).await {
        Ok(_) => Ok(()),
        Err(e) if missing_table(&e) => Err(AppError::Validation(NOT_MIGRATED.to_owned())),
        Err(e) => Err(e.into()),
    }
}

// Tests: a crash of `clear` right after step N.
#[cfg(test)]
pub(crate) static CRASH_AFTER: std::sync::Mutex<Option<u8>> = std::sync::Mutex::new(None);

fn clear_step_done(_step: u8) -> Result<(), AppError> {
    #[cfg(test)]
    if *CRASH_AFTER.lock().unwrap() == Some(_step) {
        return Err(AppError::Internal(format!("test: crashed after step {_step}")));
    }
    Ok(())
}

async fn store(db: &PgPool, domain_id: Uuid, row: Option<&Row>) -> Result<(), AppError> {
    let r = match row {
        Some(r) => sqlx::query(
            "INSERT INTO domain_local_proxies (domain_id, port, spa_fallback, previous_port, activating, recovery_note) VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (domain_id) DO UPDATE SET port = EXCLUDED.port, spa_fallback = EXCLUDED.spa_fallback, previous_port = EXCLUDED.previous_port, \
             activating = EXCLUDED.activating, recovery_note = EXCLUDED.recovery_note, updated_at = NOW()",
        )
        .bind(domain_id)
        .bind(r.port)
        .bind(r.spa_fallback)
        .bind(r.previous_port)
        .bind(r.activating)
        .bind(&r.recovery_note)
        .execute(db)
        .await,
        None => sqlx::query("DELETE FROM domain_local_proxies WHERE domain_id = $1").bind(domain_id).execute(db).await,
    };
    match r {
        Ok(_) => Ok(()),
        Err(e) if missing_table(&e) => Err(AppError::Validation(NOT_MIGRATED.to_owned())),
        Err(e) => Err(e.into()),
    }
}

/// Send the domain to `http://127.0.0.1:<port>`. Refused (422) for a port in
/// [`port_refusal`] and for a domain another app of the panel serves; a port
/// nothing listens on is taken, with a warning. The web server checks the
/// new site before it is kept; on a refusal everything is as before.
pub async fn set(db: &PgPool, config: &Config, d: &Domain, port: i64) -> Result<Status, AppError> {
    set_expect(db, config, d, port, None).await
}

/// The state of a pending row (port, clearing, previous port, activating),
/// as the recovery observed it.
type Observed = (i32, bool, Option<i32>, bool);

/// [`set`]; with `expect`, only while the row (read under the locks) is
/// still that state — otherwise nothing is done (the start's recovery must
/// not act on what a user changed since).
/// A failure of [`set_expect_at`]: whether it came from applying the site
/// (the web server refused it) or from a check before.
struct SetFailure {
    error: AppError,
    applying: bool,
}

impl SetFailure {
    fn applying(error: AppError) -> Self {
        Self { error, applying: true }
    }
}

impl From<AppError> for SetFailure {
    fn from(error: AppError) -> Self {
        Self { error, applying: false }
    }
}

async fn set_expect(db: &PgPool, config: &Config, d: &Domain, port: i64, expect: Option<Observed>) -> Result<Status, AppError> {
    set_expect_at(db, config, d, port, expect).await.map_err(|f| f.error)
}

async fn set_expect_at(db: &PgPool, config: &Config, d: &Domain, port: i64, expect: Option<Observed>) -> Result<Status, SetFailure> {
    let port = checked_port(port, config)?;
    let paths = &config.paths;
    // The domain's app lock (an app deploy, a domain delete and this do not
    // overlap) and the port claims (a Compose deploy checks this table under
    // them: no stack takes the port between the check and the row), in one
    // transaction, tried: busy is 409, nobody waits on a pooled connection.
    let _claim = try_claim(db, d.id, true).await?;
    let _domain = crate::services::web_apply::domain_lock_db(d.id).await?;
    if let Some(why) = activation_refusal(db, d, port).await? {
        return Err(AppError::Validation(why).into());
    }
    let before = row_of(db, d.id).await?;
    if expect.is_some() && before.as_ref().map(observed) != expect {
        let mut st = status(db, config, d).await?;
        st.changed = Some(false);
        return Ok(st);
    }
    if before.as_ref().is_some_and(|r| r.clearing) {
        return Err(AppError::Conflict(format!("{CLEARING_TEXT} Finish the clear first, then set the port.")).into());
    }
    // While a change is pending, another target is
    // refused; the same target is its retry,
    // with every check above run again.
    if before.as_ref().is_some_and(|r| r.pending() && r.port != i32::from(port)) {
        return Err(AppError::Conflict(PENDING_TEXT.to_owned()).into());
    }
    // What the site serves until this is active: the port before a pending
    // change, nothing for a pending first enable, else the row's port.
    let old = match &before {
        Some(r) if r.pending() => r.previous_port.and_then(|p| u16::try_from(p).ok()),
        Some(r) => u16::try_from(r.port).ok(),
        None => None,
    };
    // The site's single-page-app fallback, from the server active now
    // (MiraServe's record, Nginx's `spa.conf`): noted, for `clear` on
    // whichever server is active then — a switch in between does not carry
    // it for a proxy site. Kept from the row when the port only changes.
    let spa = match &before {
        Some(r) => r.spa_fallback,
        None if webserver::is_miraserve() => webserver::miraserve::has_spa(&d.domain).await,
        None => spa_on_nginx(crate::services::deploy_upload::nginx_spa_state(paths, &d.domain).await),
    };
    let _flight = InFlight::hold(&d.domain, old);
    // A change keeps the port before it claimed, persisted, until the new
    // one is active, so a restart in between does not leave the site on an
    // unclaimed port.
    let previous_port = match &before {
        Some(b) if b.port != i32::from(port) => Some(b.port),
        Some(b) => b.previous_port,
        None => None,
    };
    // Pending (activating) BEFORE any file is touched, also for the first
    // enable; cleared once the web server serves it.
    // A retry of a rolled-back row keeps its note (and with it what the
    // site writers take as confirmed).
    let recovery_note = before.as_ref().filter(|r| r.pending() && r.port == i32::from(port)).and_then(|r| r.recovery_note.clone());
    store(db, d.id, Some(&Row { port: i32::from(port), spa_fallback: spa, clearing: false, previous_port, activating: true, recovery_note })).await?;
    if let Err(e) = apply_proxy(paths, d, port).await {
        // Back as it was: the row, the record of the site kind, and on
        // MiraServe the site (Nginx's transaction already put its files back).
        if let Err(undo) = store(db, d.id, before.as_ref()).await {
            tracing::error!(domain = %d.domain, error = %undo, "the local proxy setting could not be put back after a refused change");
        }
        webserver::record_site_kind(&d.domain, old).await;
        if webserver::is_miraserve() {
            let back = match old {
                // A retry of a pending change: the row
                // put back names the target, which the site writer insists
                // on; the port before becomes the row's own pending change
                // first (with the checks), then is served. Refused: left to
                // the recovery, which rolls back with its own checks.
                Some(p) if before.as_ref().is_some_and(Row::pending) => match activation_refusal(db, d, p).await {
                    Ok(None) => {
                        let row = Row { port: i32::from(p), spa_fallback: spa, clearing: false, previous_port: None, activating: true, recovery_note: before.as_ref().and_then(|r| r.recovery_note.clone()) };
                        match store(db, d.id, Some(&row)).await {
                            Ok(()) => match apply_proxy(paths, d, p).await {
                                Ok(()) => activated(db, d.id).await,
                                Err(e) => Err(e),
                            },
                            Err(e) => Err(e),
                        }
                    }
                    Ok(Some(why)) => Err(AppError::Validation(why)),
                    Err(e) => Err(e),
                },
                Some(p) => apply_proxy(paths, d, p).await,
                None => restore_files(db, paths, d, spa).await,
            };
            if let Err(again) = back {
                tracing::error!(domain = %d.domain, error = %again, "the site could not be written again after a refused change");
            }
        }
        return Err(SetFailure::applying(e));
    }
    set_step_done()?;
    activated(db, d.id).await?;
    let mut st = status(db, config, d).await?;
    st.changed = Some(old != Some(port));
    if !st.hand_written_files.is_empty() {
        st.warnings.push(
            "Hand-written Nginx files of this site are still loaded (hand_written_files). If they sent the site to this app, delete them now: the switch to MiraServe refuses while they are there.".to_owned(),
        );
    }
    Ok(st)
}

/// Why [`clear`] refuses while another owner is on the domain. Pure.
#[must_use]
pub fn clear_refused_text(other: &str) -> String {
    format!("{other} The local proxy setting is kept until that is removed: turning it off now would not serve the website's files.")
}

/// Serve the domain's files again, exactly as before the setting (see
/// [`restore_files`]). Nothing to do when it is not set. Refused (409)
/// while another app of the panel is on the domain.
pub async fn clear(db: &PgPool, config: &Config, d: &Domain) -> Result<Status, AppError> {
    clear_expect(db, config, d, None).await
}

/// [`clear`]; with `expect`, only while the row is still that state (see
/// [`set_expect`]).
async fn clear_expect(db: &PgPool, config: &Config, d: &Domain, expect: Option<Observed>) -> Result<Status, AppError> {
    let paths = &config.paths;
    // The domain's app lock and the port claims, tried (see `set`): the port
    // stays claimed until the files site serves,
    // also through an undo. Released when this returns.
    let _claim = try_claim(db, d.id, true).await?;
    let _domain = crate::services::web_apply::domain_lock_db(d.id).await?;
    let Some(before) = row_of(db, d.id).await?.filter(|r| expect.is_none_or(|e| observed(r) == e)) else {
        let mut st = status(db, config, d).await?;
        st.changed = Some(false);
        return Ok(st);
    };
    // A pending change or first enable: another target.
    if before.pending() && !before.clearing {
        return Err(AppError::Conflict(PENDING_TEXT.to_owned()));
    }
    let old = u16::try_from(before.port).ok();
    // Another app of the panel is on the domain too (only possible past the
    // refusals, e.g. by hand in the database): the site still proxies, so
    // "cleared, files served" would be false.
    // Refused; the setting stays until that owner is removed.
    if let Some(why) = other_owner(db, d).await? {
        return Err(AppError::Conflict(clear_refused_text(&why)));
    }
    let _flight = InFlight::hold(&d.domain, old);
    // In three persisted steps, so a crash in between never leaves the
    // website proxying to a port nobody owns: (1) marked
    // clearing — the row and its port claim stay, the site still counts as
    // sent to a local app for every check, but is written as the files
    // site; (2) the files site written and activated; (3) the row deleted.
    // A failure or crash before (3) keeps the mark; clearing again resumes
    // at (2). Nothing undoes or finishes it by itself.
    mark_clearing(db, d.id).await?;
    clear_step_done(1)?;
    restore_files(db, paths, d, before.spa_fallback).await.map_err(|e| match e {
        AppError::Unavailable(m) => AppError::Unavailable(format!("{m} {CLEARING_TEXT}")),
        AppError::Validation(m) => AppError::Validation(format!("{m} {CLEARING_TEXT}")),
        other => AppError::Conflict(format!("{other} {CLEARING_TEXT}")),
    })?;
    clear_step_done(2)?;
    store(db, d.id, None).await?;
    let mut st = status(db, config, d).await?;
    st.changed = Some(true);
    let (user, suspended) = account_of(db, d).await?;
    st.what_visitors_get =
        visitors_with_files(&site_url(d), &docroot_of(d, user.as_deref(), paths), d.php_version.as_deref().unwrap_or("8.3"), old, suspended);
    Ok(st)
}

#[cfg(test)]
mod tests;
