//! Solo on MiraServe: the panel's site records and how they become the one
//! KDL file (crate `amira-miraserve` does the rendering, checking, writing
//! and reloading).
//!
//! Records live in `<state_dir>` (default `/opt/amira-solo/miraserve`), owned
//! by the panel user, no sudo:
//!
//! - `sites/<domain>.json` — one hosted site ([`StoredSite`]);
//! - `lb/<name>.json` — a load balancer's backends ([`StoredLb`]);
//! - `terminal/<port>.json` — a terminal session proxied under the panel;
//! - `panel.json` — the panel's hostname and certificate ([`PanelState`]).
//!
//! The functions mirror `services::nginx` one to one (create, regenerate,
//! proxy, delete, suspend, enable, test, reload), so the callers stay as
//! they are. A site is checked by MiraServe ALONE before its record is saved
//! ([`precheck`]): one bad block would make every later reload fail.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};

use amira_miraserve::model::{
    Limits, Listener, LbPolicy, PanelPaths, Protocol, ProxyRoute, ProxySpec, Sandbox, Seccomp, ServerModel, SiteKind, SiteModel, TlsPair, Upstream,
};
use amira_miraserve::{render, Applier, ApplyError, Commands};
use serde::{Deserialize, Serialize};

use crate::config::{Config, MiraserveConfig};
use crate::error::AppError;

/// Site ids of the panel's own blocks (never a domain: they hold no dot).
pub const PANEL_SITE: &str = "amira-panel";
pub const WEBMAIL_SITE: &str = "amira-webmail";
pub const ACME_SITE: &str = "amira-acme-pending";

/// Settings fixed at start.
#[derive(Debug, Clone)]
pub struct Runtime {
    pub cfg: MiraserveConfig,
    /// Where the panel binary listens (127.0.0.1).
    pub backend_port: u16,
    pub home_base: String,
    /// systemd-resolved's folder when `/etc/resolv.conf` links into it
    /// ([`resolver_tree`]), read at start: an extra read-tree, so name
    /// lookups keep working when resolved replaces its file (a network
    /// lease renewal). `None` elsewhere.
    pub resolver_tree: Option<String>,
}

static RUNTIME: OnceLock<Runtime> = OnceLock::new();
/// One writer at a time for the records and the KDL file — in this process
/// ([`LOCK`]) and across processes ([`config_lock`]).
static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Held by every writer of the records and the configuration: the process's
/// mutex, then the database lock every process shares
/// (`maintenance::web_config`). Released in the
/// other order.
struct ConfigGuard {
    _db: crate::services::maintenance::Held,
    _local: tokio::sync::MutexGuard<'static, ()>,
}

async fn config_lock() -> Result<ConfigGuard, AppError> {
    let local = LOCK.lock().await;
    let db = crate::services::maintenance::web_config().await?;
    Ok(ConfigGuard { _db: db, _local: local })
}
/// Sites MiraServe refused at the last apply (`"site <id>: <reason>"`), for the UI.
/// `amira-solo webserver convert miraserve`: write the file, start nothing.
static WRITE_ONLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// From now on every change in this process only writes MiraServe's
/// configuration file: no reload, no start, no restart. For the conversion
/// while another web server holds the ports (the switch script starts
/// MiraServe afterwards).
pub fn set_write_only(on: bool) {
    WRITE_ONLY.store(on, std::sync::atomic::Ordering::SeqCst);
}

#[must_use]
pub fn write_only() -> bool {
    WRITE_ONLY.load(std::sync::atomic::Ordering::SeqCst)
}

static REJECTED: RwLock<Vec<String>> = RwLock::new(Vec::new());
/// Things a site runs without (a custom error page that is gone…), for the UI.
static WARNINGS: RwLock<Vec<String>> = RwLock::new(Vec::new());

/// Largest custom error page copied (MiraServe's own cap is 1 MiB).
pub const MAX_ERROR_PAGE_BYTES: u64 = 256 * 1024;

impl Runtime {
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        let mut cfg = config.web.miraserve.clone();
        // `amira-solo webserver convert miraserve` runs
        // before the switch writes `[web.miraserve]`, and a reload cannot
        // add a listener: the panel's port must be in the file MiraServe
        // starts with. The panel's own port is known from `[panel] port`.
        if cfg.panel_port.is_none() {
            cfg.panel_port = config.panel.port;
        }
        let resolver_tree = resolver_tree(std::fs::read_link(RESOLV_CONF).ok().as_deref()).map(str::to_owned);
        Self { cfg, backend_port: config.server.port, home_base: config.paths.home_base.clone(), resolver_tree }
    }
}

/// The resolver file every program reads.
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// Where systemd-resolved keeps the files `/etc/resolv.conf` links to.
pub const RESOLVED_DIR: &str = "/run/systemd/resolve";

/// [`RESOLVED_DIR`] when `/etc/resolv.conf` is a link into it (`link`: the
/// link's target, relative to `/etc` or absolute; `None`: not a link). Only
/// the folder of systemd-resolved — a link anywhere else, or a plain file,
/// gives `None`. `/var/run` is the same as `/run`.
#[must_use]
pub fn resolver_tree(link: Option<&Path>) -> Option<&'static str> {
    use std::path::Component;
    let link = link?;
    let joined = if link.is_absolute() { link.to_path_buf() } else { Path::new("/etc").join(link) };
    // Lexically: the folder may be missing while resolved is stopped.
    let mut parts: Vec<String> = Vec::new();
    for c in joined.components() {
        match c {
            Component::Normal(n) => parts.push(n.to_string_lossy().into_owned()),
            Component::ParentDir => {
                parts.pop();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    if parts.first().map(String::as_str) == Some("var") && parts.get(1).map(String::as_str) == Some("run") {
        parts.remove(0);
    }
    let inside = parts.len() > 3 && parts[..3] == ["run", "systemd", "resolve"];
    inside.then_some(RESOLVED_DIR)
}

pub fn init(config: &Config) {
    let _ = RUNTIME.set(Runtime::from_config(config));
    // Before any task: what the binary takes, and what it runs now (for the
    // panel's own checks of the sites).
    if let Some(rt) = RUNTIME.get() {
        run_probe(Path::new(&rt.cfg.binary));
        note_live_config(&rt.cfg.config_path);
    }
}

/// MiraServe's records folder, known on an Nginx server too: a domain
/// deleted there must not leave its MiraServe record behind (the next
/// switch would serve the deleted site again).
static RECORDS_DIR: OnceLock<PathBuf> = OnceLock::new();

pub fn init_records(config: &Config) {
    let _ = RECORDS_DIR.set(PathBuf::from(&config.web.miraserve.state_dir));
}

fn records_dir() -> Option<&'static Path> {
    RUNTIME.get().map(|rt| Path::new(&rt.cfg.state_dir)).or_else(|| RECORDS_DIR.get().map(PathBuf::as_path))
}

/// A deleted domain's certificate copies are removed by the helper only when
/// no file of MiraServe's configuration names them any more — after the
/// apply that drops the site AND the one after it (the previous file is kept
/// for a roll back). Each pending domain is a file in `cert-remove/` holding
/// how many applies are still to come (the copies cannot be removed while
/// the running configuration still names them).
async fn queue_cert_removal(domain: &str) {
    let Some(base) = records_dir() else { return };
    let d = base.join("cert-remove");
    if tokio::fs::create_dir_all(&d).await.is_ok() {
        let _ = tokio::fs::write(d.join(domain), b"2").await;
    }
}

/// After a successful apply (the config lock held): remove the copies of
/// the queued domains that have no record (again).
async fn drain_cert_removals(rt: &Runtime) {
    let d = dir(rt, "cert-remove");
    let Ok(mut rd) = tokio::fs::read_dir(&d).await else { return };
    while let Ok(Some(entry)) = rd.next_entry().await {
        let path = entry.path();
        let Some(domain) = entry.file_name().to_str().and_then(|n| safe_name(n).ok()) else {
            let _ = tokio::fs::remove_file(&path).await;
            continue;
        };
        if dir(rt, "sites").join(format!("{domain}.json")).exists() {
            // The domain is back: its copies are its own again.
            let _ = tokio::fs::remove_file(&path).await;
            continue;
        }
        if !rt.cfg.run_as.is_empty() {
            let _ = tokio::process::Command::new("sudo").args(["-n", &rt.cfg.cert_helper, "remove", &domain]).output().await;
        }
        let left = tokio::fs::read_to_string(&path).await.ok().and_then(|t| t.trim().parse::<u8>().ok()).unwrap_or(1);
        if left <= 1 {
            let _ = tokio::fs::remove_file(&path).await;
        } else {
            let _ = tokio::fs::write(&path, (left - 1).to_string()).await;
        }
    }
}

/// On a server that runs Nginx: the MiraServe record of a deleted domain
/// goes too, and its certificate copies are queued for the next MiraServe
/// apply. Errors are logged (the Nginx delete itself succeeded).
pub async fn forget_site_offline(domain: &str) {
    let Ok(domain) = safe_name(domain) else { return };
    let Some(base) = records_dir() else { return };
    let record = base.join("sites").join(format!("{domain}.json"));
    match tokio::fs::remove_file(&record).await {
        Ok(()) => tracing::info!(%domain, "MiraServe's record of the deleted domain removed"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(%domain, error = %e, "MiraServe's record of the deleted domain could not be removed"),
    }
    queue_cert_removal(&domain).await;
}

#[must_use]
pub fn runtime() -> Option<&'static Runtime> {
    RUNTIME.get()
}

fn rt() -> Result<&'static Runtime, AppError> {
    RUNTIME.get().ok_or_else(|| AppError::Internal("the MiraServe backend is not initialised".to_owned()))
}

#[must_use]
pub fn last_rejected() -> Vec<String> {
    REJECTED.read().map(|r| r.clone()).unwrap_or_default()
}

#[must_use]
pub fn last_warnings() -> Vec<String> {
    WARNINGS.read().map(|r| r.clone()).unwrap_or_default()
}

/// Sites MiraServe set aside at the last reload (quarantined: they answer
/// 503), as `<site>: <reason>`.
static QUARANTINED_SITES: std::sync::RwLock<Vec<String>> = std::sync::RwLock::new(Vec::new());

/// Tenant sites MiraServe isolates at the last apply (W026: a root leaves
/// the site's owner-dir; MiraServe answers 503 for that site only), as
/// `<site>: <reason>`.
static ISOLATED_SITES: std::sync::RwLock<Vec<String>> = std::sync::RwLock::new(Vec::new());

/// Why MiraServe does not serve `domain` now: left out of the configuration
/// by the panel's check, or quarantined by MiraServe at the last reload.
/// `None`: it is served. (Shown as offline on the site's page and in MCP.)
#[must_use]
pub fn site_problem(domain: &str) -> Option<String> {
    let domain = domain.to_ascii_lowercase();
    let prefix = format!("site {domain}:");
    if let Some(r) = last_rejected().into_iter().find(|r| r.starts_with(&prefix)) {
        return Some(r);
    }
    let q_prefix = format!("{domain}:");
    if let Some(i) = ISOLATED_SITES.read().ok().and_then(|v| v.iter().find(|i| i.starts_with(&q_prefix)).cloned()) {
        return Some(format!("MiraServe isolates it (it answers 503): {i}"));
    }
    QUARANTINED_SITES
        .read()
        .ok()
        .and_then(|q| q.iter().find(|q| q.starts_with(&q_prefix) || **q == domain).cloned())
        .map(|q| format!("MiraServe set it aside (it answers 503): {q}"))
}

/// `Err` when MiraServe does not serve `domain` after the last apply: an
/// API call that changed the site must not answer 200 (and skip its undo)
/// while the site is not served. Left out by the panel's check, and also
/// quarantined or isolated by MiraServe at the reload (such a site answers
/// 503).
pub fn ensure_served(domain: &str) -> Result<(), AppError> {
    match site_problem(domain) {
        Some(reason) => Err(AppError::Validation(format!("MiraServe does not serve this site — {reason}"))),
        None => Ok(()),
    }
}

// ── records ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum StoredKind {
    /// Files and PHP through the account's PHP-FPM pool.
    Php { username: String, php_version: String, docroot: String },
    /// An app (Node.js, Python, binary, container) on `127.0.0.1:port`.
    Proxy { port: u16 },
}

/// One of a site's two names (`<domain>`, `www.<domain>`) only redirects to
/// the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredHostRedirect {
    /// `true`: `<domain>` → `www.<domain>`; `false`: `www.<domain>` → `<domain>`.
    pub to_www: bool,
    pub status: u16,
    /// Keep path AND query (`{uri}`); `false`: the path only.
    #[serde(default = "yes")]
    pub keep_query: bool,
}

/// One hosted site, as the panel last asked for it.
/// The Hotlink Protection page's settings, as Nginx gets them: the site's
/// own names are always allowed, `allowed_domains` are the extra ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredHotlink {
    pub allowed_domains: Vec<String>,
    pub extensions: Vec<String>,
    /// A request without a `Referer` header is served.
    pub allow_empty_referrer: bool,
    /// Where a refused request is sent (302); `None`: 403.
    #[serde(default)]
    pub redirect_url: Option<String>,
}

/// The one rewrite rule of a site's hotlink protection: its own names
/// (`names`, as Nginx's `server_names`) plus the extra allowed domains.
pub fn hotlink_rule(names: &[String], h: &StoredHotlink) -> Result<amira_miraserve::RewriteRule, AppError> {
    let mut all: Vec<String> = names.to_vec();
    all.extend(h.allowed_domains.iter().cloned());
    amira_miraserve::render::hotlink_rule(&all, &h.extensions, h.allow_empty_referrer, h.redirect_url.as_deref()).map_err(|e| AppError::Validation(format!("Hotlink protection: {e}")))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSite {
    pub domain: String,
    pub kind: StoredKind,
    #[serde(default)]
    pub cert: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub suspended: bool,
    /// `/` or `/blog`: folders with an app that answers through index.php.
    #[serde(default)]
    pub front_controllers: Vec<String>,
    /// A WordPress install is on the site: MiraServe's `wordpress-hardened`.
    #[serde(default)]
    pub wordpress: bool,
    /// Single-page app: unknown paths get /index.html.
    #[serde(default)]
    pub spa: bool,
    /// Redirects (the Redirects page): exact paths, folders (`/old/*`), the
    /// whole site (`/*`), with the target in MiraServe's form.
    #[serde(default)]
    pub redirects: Vec<StoredRedirect>,
    /// `www.<domain>` only redirects to `<domain>`, or the other way round.
    #[serde(default)]
    pub host_redirect: Option<StoredHostRedirect>,
    /// Redirects with a regular expression (the Redirects page): rewrite
    /// rules that redirect, in front of the imported ones.
    #[serde(default)]
    pub regex_redirects: Vec<amira_miraserve::RewriteRule>,
    /// Rewrite rules converted from the site's `.htaccess` files.
    #[serde(default)]
    pub rewrites: Vec<amira_miraserve::RewriteRule>,
    /// Hotlink protection (the Hotlink Protection page), when it is on.
    #[serde(default)]
    pub hotlink: Option<StoredHotlink>,
    /// Status → the panel-owned COPY of the page (absolute path under
    /// `error_pages_dir`). MiraServe only ever reads the copy: a file in an
    /// account's home must never decide whether a site, or the server, loads.
    #[serde(default)]
    pub error_pages: BTreeMap<u16, String>,
    /// Status → URL path of the page in the document root, as the user
    /// entered it (`/errors/404.html`). The copy is refreshed from it.
    #[serde(default)]
    pub error_page_sources: BTreeMap<u16, String>,
    /// Response header changes of the whole site (from a
    /// `.htaccess` import; MiraServe 564ece7). Written only when the
    /// installed MiraServe takes `headers`.
    #[serde(default)]
    pub headers: Vec<amira_miraserve::HeaderChange>,
    /// Visitor lists from a `.htaccess` import: `""` for the whole site,
    /// else the folder (`members/`). EXPERIMENTAL ([`uses`]).
    #[serde(default)]
    pub access: BTreeMap<String, Vec<amira_miraserve::AccessRule>>,
    /// Password-protected folders (the Directory Privacy page).
    /// EXPERIMENTAL ([`uses`]).
    #[serde(default)]
    pub protected: Vec<StoredProtected>,
    /// HTTPS is forced (`domains.force_https`, written by the domain update
    /// and the conversion; never `ssl_enabled`, which the renewer selects
    /// on): with a valid certificate, plain HTTP redirects. Off, or without
    /// a valid certificate, the site answers over plain HTTP — MiraServe
    /// 0.1.3's `http "serve"` ([`http_for`]). Records from before: on.
    #[serde(default = "yes")]
    pub force_https: bool,
}

/// One password-protected folder: its users file is the panel's own (bcrypt
/// only, outside every served root).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredProtected {
    /// `/` (the whole site) or `members/sub` (no leading slash).
    pub folder: String,
    pub users_file: String,
    pub realm: String,
}

/// What the installed MiraServe takes (`miraserve check` on tiny files),
/// and whether the last attempt failed — ONE value. The lock is held only
/// to read or write it, never while the binary runs: readers get the last
/// known state at once. One probe at a time ([`PROBING`]); a failure is
/// recorded only while nothing was learnt (a late failure never hides an
/// answer already cached). The first probe runs at [`init`] (before any
/// task); a failed one is asked again in the background at most every
/// [`REPROBE_AFTER`], and by the minute task ([`activate_pending`]).
#[derive(Debug, Clone, Copy)]
struct ProbeState {
    features: Option<amira_miraserve::features::Features>,
    /// A probe was made (answered or failed).
    attempted: bool,
    /// The installed binary is MiraServe 0.1.0 or later (asked with the probe).
    release_0_1: bool,
    /// When the last failed attempt was made.
    failed_at: Option<std::time::Instant>,
}

static PROBE: std::sync::Mutex<ProbeState> = std::sync::Mutex::new(ProbeState { features: None, attempted: false, release_0_1: false, failed_at: None });

/// A probe is running (single flight).
static PROBING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A failed probe is not made again before this (callers in between see
/// the failure; nothing is written from defaults meanwhile).
const REPROBE_AFTER: std::time::Duration = std::time::Duration::from_secs(20);

/// Ask the binary now (blocking: every run of it is bounded,
/// `amira_miraserve::features::RUN_TIMEOUT`) unless a probe is running
/// already, and record the answer. Never called with [`PROBE`] held.
fn run_probe(binary: &Path) {
    if PROBING.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return;
    }
    let result = amira_miraserve::features::try_probe_with_version(binary);
    {
        let mut p = PROBE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        p.attempted = true;
        match result {
            Ok((f, version)) => {
                p.release_0_1 = amira_miraserve::features::is_release_0_1(version);
                tracing::info!(headers = f.headers, file_tests = f.file_tests, access = f.access, basic_auth = f.basic_auth, owner_dir = f.owner_dir, deny_list = f.deny_list, ?version, "MiraServe features (probe)");
                p.features = Some(f);
                p.failed_at = None;
            }
            Err(why) if p.features.is_none() => {
                tracing::error!("MiraServe features could not be probed: {why}");
                p.failed_at = Some(std::time::Instant::now());
            }
            Err(why) => tracing::warn!("a MiraServe probe failed but an earlier one answered: {why}"),
        }
    }
    PROBING.store(false, std::sync::atomic::Ordering::Release);
}

/// The probe state. Never probed yet (a command run without [`init`]): the
/// first probe is made now. Nothing known and a failed attempt old enough:
/// asked again in the background, and the last state is returned at once.
fn probe_state(binary: &Path) -> ProbeState {
    let seen = probe_seen();
    if !seen.attempted {
        run_probe(binary);
        return probe_seen();
    }
    if seen.features.is_none() && seen.failed_at.is_none_or(|t| t.elapsed() >= REPROBE_AFTER) && !PROBING.load(std::sync::atomic::Ordering::Acquire) {
        let binary = binary.to_path_buf();
        std::thread::spawn(move || run_probe(&binary));
    }
    seen
}

/// The probe state as it is, without probing.
fn probe_seen() -> ProbeState {
    *PROBE.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What the panel writes: what the installed MiraServe takes. Visitor lists
/// and the whole-site password: with MiraServe 0.1.0 or later (before it only
/// with `experimental_access_auth`), unless `access_auth = false` (the
/// emergency off-switch). No runtime (the Nginx product, tests): nothing.
#[must_use]
pub fn uses() -> amira_miraserve::features::Features {
    let Some(rt) = RUNTIME.get() else { return amira_miraserve::features::Features::default() };
    let state = probe_state(Path::new(&rt.cfg.binary));
    let probed = state.features.unwrap_or_default();
    let access_auth = rt.cfg.access_auth && (state.release_0_1 || rt.cfg.experimental_access_auth);
    // owner-dir: only when the binary also has the server-level ACME
    // webroot (MiraServe 1a77e01: the challenge answers come before
    // owner-dir, and no per-site ACME route is written). Never beside the
    // per-site route — its root is outside the account, and such a site
    // answers 503 (W026). An install that
    // asked for it (`[web.miraserve] owner_dir = true`) on a binary that
    // cannot is REFUSED at the apply ([`refuse_unsafe_owner_dir`]), never
    // served without it.
    let owner_dir = owner_dir_on(probed.owner_dir, probed.acme_webroot);
    amira_miraserve::features::Features { headers: probed.headers, file_tests: probed.file_tests, access: probed.access && access_auth, basic_auth: probed.basic_auth && access_auth, owner_dir, reload_json: probed.reload_json, acme_webroot: probed.acme_webroot, streamed_answers: probed.streamed_answers, http_serve: probed.http_serve, deny_list: probed.deny_list && rt.cfg.deny_lists }
}

/// The IP blocklists and Bot Protection's rules are enforced through address
/// lists and labelled refusal rules (MiraServe 0.1.11+ with `deny-list`,
/// `[web.miraserve] deny_lists` not switched off). Without a runtime (the
/// Nginx product, tests): no.
#[must_use]
pub fn lists_in_use() -> bool {
    RUNTIME.get().is_some() && uses().deny_list
}

/// The installed MiraServe takes address lists but `[web.miraserve]
/// deny_lists = false` switched them off (the kill switch): IP blocklists
/// and Bot Protection are then not enforced at all — never in the older
/// `access` form, which holds 256 entries.
#[must_use]
pub fn lists_switched_off() -> bool {
    let Some(rt) = RUNTIME.get() else { return false };
    if rt.cfg.deny_lists {
        return false;
    }
    let _ = uses();
    probe_seen().features.is_some_and(|f| f.deny_list)
}

/// The probe could not be made: whether lists are in use is not known.
#[must_use]
pub fn probe_failed() -> bool {
    // (Not asked yet counts as not known: nothing is written from defaults.)
    RUNTIME.get().is_some() && probe_seen().features.is_none()
}

/// Address lists are wanted (`[web.miraserve] deny_lists` is not off) but
/// the installed MiraServe could not be asked whether it takes them (the
/// probe failed; asked again at every call until it answers). Not "not
/// supported": a change is owed, never dropped, and refused only for now.
#[must_use]
pub fn lists_unknown() -> bool {
    let _ = uses();
    lists_unknown_seen()
}

/// The installed MiraServe could not be asked what it supports, whatever
/// `deny_lists` says (asked again now). Nothing may be written from the
/// defaults then.
#[must_use]
pub fn features_unknown() -> bool {
    if RUNTIME.get().is_none() {
        return false;
    }
    let _ = uses();
    probe_failed()
}

/// [`lists_unknown`] from the last probe, without asking again (for a
/// caller that has just called [`uses`]).
#[must_use]
pub fn lists_unknown_seen() -> bool {
    RUNTIME.get().is_some_and(|rt| rt.cfg.deny_lists) && probe_failed()
}

/// owner-dir is written only with the server-level ACME webroot: then no
/// per-site ACME route exists ([`PanelPaths::acme_webroot`] is `None`), so
/// the two are never in one site (an owner-dir site beside such a route
/// answers 503; W026). The route-less [`ACME_SITE`] is fine beside it. Pure.
#[must_use]
pub fn owner_dir_on(probed_owner_dir: bool, probed_acme_webroot: bool) -> bool {
    probed_owner_dir && probed_acme_webroot
}

/// The site of the names waiting for a certificate that no site has yet
/// (`mail.<domain>`, the panel's name before its setup), written whenever
/// there are such names. MiraServe answers server-level `acme-webroot`
/// tokens only for hosts of a configured site (0.1.2, 0.1.3; any other
/// host is 421), so the names need a site of their own even then. With
/// the server-level webroot it carries no challenge route (the token
/// lookup runs before any handler) and never owner-dir; without it, the
/// renderer adds the per-site route as before. Its root is the webroot,
/// which serves nothing else: MiraServe refuses hidden folders in a
/// document root, and the tokens live in `.well-known/`. Pure.
#[must_use]
pub fn acme_site(acme_hosts: &[String], taken: &[&String], root: &str) -> Option<SiteModel> {
    let hosts: Vec<String> = acme_hosts.iter().map(|h| h.to_ascii_lowercase()).filter(|h| !taken.contains(&h)).collect();
    // Only the ACME route matters; the root holds nothing public.
    (!hosts.is_empty()).then(|| SiteModel::new(ACME_SITE, hosts, SiteKind::Static { root: root.to_owned(), spa_fallback: false }))
}


/// The 422 of a feature the installed MiraServe (or the panel's switch)
/// does not allow yet.
#[must_use]
pub fn not_yet(what: &str) -> AppError {
    AppError::Validation(format!("{what}: not available on MiraServe yet"))
}

const fn yes() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRedirect {
    pub source: String,
    pub target: String,
    pub status: u16,
}

/// A load balancer's backends (`services::load_balancer`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredLb {
    pub name: String,
    /// `(host:port, weight)`.
    pub backends: Vec<(String, u32)>,
    /// `round_robin` or `least_conn`.
    pub algorithm: String,
    /// Active health check of the backends, when switched on in the panel.
    #[serde(default)]
    pub health: Option<StoredHealth>,
    /// The site the balancer belongs to. Merge 1.29: upstream names come
    /// from the balancer's id (`amira_lb_<id>`, services::load_balancer), so
    /// the site is recorded here; records without it (written before) are
    /// found by the old `<domain with _ for .>_<name>` prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredHealth {
    pub path: String,
    pub interval_secs: u32,
    pub timeout_secs: Option<u32>,
    pub retries: Option<u32>,
}

/// The panel's own hostname and certificate (the setup wizard / Settings).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PanelState {
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub cert: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub webmail_host: Option<String>,
    /// Names that must answer the ACME challenge while a certificate is
    /// being requested (Nginx used a temporary vhost for this).
    #[serde(default)]
    pub acme_hosts: Vec<String>,
    /// The machine's stable global IPv6 addresses (`[2001:db8::7]`), read
    /// when the state is loaded — never stored: the panel answers on them
    /// even when the installer did not list them in `panel_hosts`.
    #[serde(skip)]
    pub local_hosts: Vec<String>,
    /// The IP blocklist (IP Database page): addresses every hosted site
    /// refuses with 403 (`access` deny lines in front of the site's own
    /// list). EXPERIMENTAL ([`uses`]). Not used with address lists
    /// ([`lists_in_use`]: [`Self::guard`] instead).
    #[serde(default)]
    pub blocklist: Vec<String>,
    /// The IP blocklists and Bot Protection's rules as address lists and
    /// refusal rules of every hosted site (MiraServe 0.1.11+,
    /// [`lists_in_use`]; written by [`set_guard`]). Never on the panel's own
    /// sites.
    #[serde(default, skip_serializing_if = "crate::services::ip_filters::GuardRefs::is_empty")]
    pub guard: crate::services::ip_filters::GuardRefs,
    /// Website → paths the AI Security Guard denies (403): refusal rules in
    /// front of the site's own ([`set_guard_paths`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub guard_paths: BTreeMap<String, Vec<String>>,
}

/// Everything read from the state folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    pub sites: Vec<StoredSite>,
    /// Site records that are there but cannot be read: no configuration is
    /// written while there is one (it would drop that site).
    pub unreadable: Vec<String>,
    pub lbs: Vec<StoredLb>,
    pub terminals: Vec<StoredTool>,
    pub panel: PanelState,
}

/// An open terminal (ttyd) or code editor (code-server) session, proxied
/// under the panel at `/terminal/<port>/<token>/` or `/code/<port>/<token>/`.
/// The token is the session's secret: it exists in this record, in the
/// route of the KDL file (readable by the panel and MiraServe only) and in
/// the browser's address — never in a command line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredTool {
    pub port: u16,
    #[serde(default)]
    pub token: String,
    /// `terminal` or `codeserver`.
    #[serde(default)]
    pub kind: String,
}

impl StoredTool {
    /// The URL path the session answers on, without the trailing `/`.
    /// `None` for a record without a usable token.
    #[must_use]
    pub fn path(&self) -> Option<String> {
        let ok = (16..=128).contains(&self.token.len()) && self.token.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        let folder = match self.kind.as_str() {
            "terminal" => "terminal",
            "codeserver" => "code",
            _ => return None,
        };
        ok.then(|| format!("/{folder}/{}/{}", self.port, self.token))
    }
}

fn safe_name(name: &str) -> Result<String, AppError> {
    let ok = !name.is_empty()
        && name.len() <= 253
        && !name.starts_with('.')
        && !name.contains("..")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(name.to_ascii_lowercase())
    } else {
        Err(AppError::Validation(format!("'{name}' contains characters not safe for the web server configuration")))
    }
}

fn dir(rt: &Runtime, sub: &str) -> PathBuf {
    Path::new(&rt.cfg.state_dir).join(sub)
}

async fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), AppError> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(|e| AppError::Io(format!("{}: {e}", parent.display())))?;
    }
    let text = serde_json::to_string_pretty(value).map_err(|e| AppError::Internal(e.to_string()))?;
    // Temporary file + rename: a crash never leaves half a record.
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    tokio::fs::write(&tmp, text).await.map_err(|e| AppError::Io(format!("{}: {e}", tmp.display())))?;
    // The records are the panel's alone. A session record holds the
    // session's secret: other members of the panel's group (the PHP and
    // web server users) must not read it — the folder is 0700, a file 0600.
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).await;
        if let Some(parent) = path.parent().filter(|p| p.file_name().is_some_and(|n| n == "terminal")) {
            let _ = tokio::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).await;
        }
    }
    tokio::fs::rename(&tmp, path).await.map_err(|e| AppError::Io(format!("{}: {e}", path.display())))
}

async fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    read_json_checked(path).await.ok().flatten()
}

/// `Ok(None)`: no such file. `Err`: the file is there and cannot be read or
/// parsed (said in the log) — never the same as "no record".
async fn read_json_checked<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>, String> {
    let text = match tokio::fs::read_to_string(path).await {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            tracing::error!(file = %path.display(), error = %e, "web server record cannot be read (owner or mode?)");
            return Err(format!("{}: {e}", path.display()));
        }
    };
    serde_json::from_str(&text).map(Some).map_err(|e| {
        tracing::error!(file = %path.display(), error = %e, "web server record cannot be parsed");
        format!("{}: {e}", path.display())
    })
}

/// Every record of a folder, and the files that are there but could not be
/// read (a record that cannot be read is named, never skipped).
/// The folder itself counts too: one that cannot
/// be opened or listed is not an empty list. Only a folder that does not
/// exist is empty.
async fn read_dir_json_checked<T: for<'de> Deserialize<'de>>(folder: &Path) -> (Vec<T>, Vec<String>) {
    let mut names = Vec::new();
    let mut bad = Vec::new();
    match tokio::fs::read_dir(folder).await {
        Ok(mut rd) => loop {
            match rd.next_entry().await {
                Ok(Some(entry)) => {
                    let p = entry.path();
                    if p.extension().is_some_and(|e| e == "json") {
                        names.push(p);
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::error!(folder = %folder.display(), error = %e, "web server records cannot be listed");
                    bad.push(format!("{}: {e}", folder.display()));
                    break;
                }
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::error!(folder = %folder.display(), error = %e, "web server records cannot be listed (owner or mode?)");
            bad.push(format!("{}: {e}", folder.display()));
        }
    }
    names.sort();
    let mut out = Vec::with_capacity(names.len());
    for p in names {
        match read_json_checked::<T>(&p).await {
            Ok(Some(v)) => out.push(v),
            Ok(None) => {}
            Err(e) => bad.push(e),
        }
    }
    (out, bad)
}

async fn read_dir_json<T: for<'de> Deserialize<'de>>(folder: &Path) -> Vec<T> {
    let mut names = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(folder).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let p = entry.path();
            if p.extension().is_some_and(|e| e == "json") {
                names.push(p);
            }
        }
    }
    // Sorted: the KDL file must not depend on the order the disk lists files.
    names.sort();
    let mut out = Vec::with_capacity(names.len());
    for p in names {
        if let Some(v) = read_json::<T>(&p).await {
            out.push(v);
        }
    }
    out
}

/// A record that is there but cannot be read is an error, never "no
/// record" (a change would then write a fresh record over it).
async fn load_site(rt: &Runtime, domain: &str) -> Result<Option<StoredSite>, AppError> {
    read_json_checked(&dir(rt, "sites").join(format!("{domain}.json")))
        .await
        .map_err(|e| AppError::Internal(format!("the web server record of {domain} cannot be read: {e}")))
}

/// [`load_site`] for readers that only ask (a record that cannot be read
/// answers like none; it is logged).
async fn peek_site(rt: &Runtime, domain: &str) -> Option<StoredSite> {
    load_site(rt, domain).await.ok().flatten()
}

async fn save_site(rt: &Runtime, site: &StoredSite) -> Result<(), AppError> {
    // Every record write holds the maintenance lock (shared): a switch that
    // took it exclusively sees no writer between its snapshot and its end
    // — background tasks and the CLI included.
    let _maintenance = crate::services::maintenance::shared().await?;
    write_json(&dir(rt, "sites").join(format!("{}.json", site.domain)), site).await
}

/// The panel's own record; one that cannot be read is an error, never the
/// defaults (a write would publish or store those).
async fn load_panel(rt: &Runtime) -> Result<PanelState, String> {
    read_json_checked(&Path::new(&rt.cfg.state_dir).join("panel.json")).await.map(Option::unwrap_or_default)
}

pub async fn load_state(rt: &Runtime) -> State {
    let (sites, mut unreadable) = read_dir_json_checked(&dir(rt, "sites")).await;
    let (lbs, bad_lbs) = read_dir_json_checked(&dir(rt, "lb")).await;
    let (terminals, bad_terminals) = read_dir_json_checked::<StoredTool>(&dir(rt, "terminal")).await;
    unreadable.extend(bad_lbs);
    unreadable.extend(bad_terminals);
    let panel = match load_panel(rt).await {
        Ok(p) => p,
        Err(e) => {
            unreadable.push(e);
            PanelState::default()
        }
    };
    State {
        sites,
        unreadable,
        lbs,
        terminals,
        panel: PanelState { local_hosts: crate::services::local_addrs::ipv6_site_names(), ..panel },
    }
}

// ── records → model (pure: tested without a server) ─────────────────────────

fn tls(cert: Option<&String>, key: Option<&String>) -> Option<TlsPair> {
    match (cert, key) {
        (Some(c), Some(k)) => Some(TlsPair { cert: c.clone(), key: k.clone() }),
        _ => None,
    }
}

/// Long-lived connections (WebSocket, SSE, terminals): Nginx had
/// `proxy_read_timeout` of an hour or a day on these.
fn long_lived(mut proxy: ProxySpec) -> ProxySpec {
    proxy.response_timeout_secs = Some(3600);
    proxy.body_idle_timeout_secs = Some(86_400);
    proxy
}

/// The load balancer of a domain: `services::load_balancer` names the
/// upstream `<domain with _ for .>_<name>`.
fn lb_for<'a>(domain: &str, lbs: &'a [StoredLb]) -> Option<&'a StoredLb> {
    if let Some(lb) = lbs.iter().find(|lb| lb.domain.as_deref() == Some(domain)) {
        return Some(lb);
    }
    let prefix = format!("{}_", domain.replace('.', "_"));
    lbs.iter().find(|lb| lb.domain.is_none() && lb.name.starts_with(&prefix) && !lb.backends.is_empty())
}

/// The port a parked balancer's site proxies to (switched off, or no
/// backend switched on): nothing listens there, the site answers 502 —
/// as Nginx's parked upstream `server 127.0.0.1:9 down;`.
pub const PARKED_PORT: u16 = 9;

#[must_use]
pub fn site_model(site: &StoredSite, lbs: &[StoredLb]) -> SiteModel {
    site_model_with(site, lbs, uses())
}

/// [`site_model`] with the features the installed MiraServe (and the
/// panel's experimental switch) allow. Pure.
pub fn site_model_with(site: &StoredSite, lbs: &[StoredLb], uses: amira_miraserve::features::Features) -> SiteModel {
    let kind = match &site.kind {
        StoredKind::Php { username, php_version, docroot } => SiteKind::Php {
            root: docroot.clone(),
            fpm_socket: format!("/run/php/php{php_version}-fpm-{username}.sock"),
            front_controllers: site.front_controllers.clone(),
            spa_fallback: site.spa,
            // Nginx's fastcgi_read_timeout default is 60 s; build() puts the
            // site's own max_execution_time here (php_route_timeout).
            fastcgi_timeout_secs: Some(60),
            // build() writes the pool's own number (streamed_answers_for),
            // when the installed MiraServe takes it.
            max_streamed_answers: None,
        },
        StoredKind::Proxy { port } => match lb_for(&site.domain, lbs) {
            Some(lb) if lb.backends.is_empty() => SiteKind::ReverseProxy { proxy: long_lived(ProxySpec::local_app(PARKED_PORT)) },
            Some(lb) => SiteKind::LoadBalancer {
                proxy: long_lived(ProxySpec {
                    upstreams: lb.backends.iter().map(|(addr, weight)| Upstream { url: format!("http://{}", crate::services::load_balancer::connect_address(addr)), weight: (*weight).max(1) }).collect(),
                    policy: if lb.algorithm == "least_conn" { LbPolicy::LeastConn } else { LbPolicy::RoundRobin },
                    health_check: lb.health.as_ref().map(|h| amira_miraserve::HealthCheck {
                        path: h.path.clone(),
                        interval_secs: h.interval_secs.max(1),
                        timeout_secs: h.timeout_secs,
                        unhealthy_threshold: h.retries,
                    }),
                    ..ProxySpec::local_app(*port)
                }),
            },
            None => SiteKind::ReverseProxy { proxy: long_lived(ProxySpec::local_app(*port)) },
        },
    };
    // Same names as the Nginx template: the domain and its www.
    let mut model = SiteModel::new(&site.domain, vec![site.domain.clone(), format!("www.{}", site.domain)], kind);
    model.tls = tls(site.cert.as_ref(), site.key.as_ref());
    model.suspended = site.suspended;
    // The account's home: every root of a tenant site must resolve inside
    // it (MiraServe: that site alone answers 503 otherwise). Only when the
    // binary takes it, and only for a document root in that home.
    if uses.owner_dir {
        if let StoredKind::Php { username, docroot, .. } = &site.kind {
            let home = format!("/home/{username}");
            if !username.is_empty() && !username.contains('/') && !username.starts_with('.') && docroot.starts_with(&format!("{home}/")) {
                model.owner_dir = Some(home);
            }
        }
    }
    model.wordpress_hardened = site.wordpress;
    model.redirects = site.redirects.iter().map(|r| amira_miraserve::RedirectRoute { pattern: r.source.clone(), target: r.target.clone(), status: r.status }).collect();
    // Rewrite rules run before every route: regex redirects first (the
    // owner made them by hand), then hotlink protection, then what the
    // .htaccess import produced. (A hotlink setting that no longer fits —
    // it was checked when it was saved — makes the site fail its check,
    // which names the site; it is never dropped silently.)
    model.rewrites = Vec::new();
    // Certificate tokens come only from the server's ACME webroot (answered
    // before any site rule): a token that is not there is 404, never a file
    // of the same name in the site's own folder.
    if uses.acme_webroot {
        model.rewrites.push(amira_miraserve::RewriteRule::new(r"^/\.well-known/acme-challenge/", amira_miraserve::RewriteAction::Deny { status: 404 }));
    }
    model.rewrites.extend(site.regex_redirects.iter().cloned());
    if let Some(h) = &site.hotlink {
        match hotlink_rule(&model.hosts, h) {
            Ok(rule) => model.rewrites.push(rule),
            Err(_) => model.rewrites.push(amira_miraserve::RewriteRule::new("", amira_miraserve::RewriteAction::Deny { status: 403 })),
        }
    }
    // A rule with a positive file test (MiraServe 564ece7) is left out when
    // the installed binary does not take it (a downgrade): one rule less is
    // better than a configuration MiraServe refuses.
    model.rewrites.extend(site.rewrites.iter().filter(|r| uses.file_tests || !(r.if_file || r.if_regular_file)).cloned());
    // The site's header changes; visitor lists and password-
    // protected folders (experimental).
    if uses.headers {
        model.guard.headers = site.headers.clone();
    }
    // Site level only: a folder's list or
    // password is never written for MiraServe (the panel refuses to make one).
    if uses.access {
        // ("/" read as "" too: older records.)
        if let Some(list) = site.access.get("").or_else(|| site.access.get("/")) {
            model.guard.access = list.clone();
        }
    }
    if uses.basic_auth {
        if let Some(p) = site.protected.iter().find(|p| p.folder.trim_matches('/').is_empty()) {
            model.guard.basic_auth = Some(amira_miraserve::BasicAuth { users_file: p.users_file.clone(), realm: p.realm.clone() });
        }
    }
    if let Some(hr) = &site.host_redirect {
        let www = format!("www.{}", site.domain);
        // The name that serves the site comes first; the other only redirects.
        let (serves, redirects) = if hr.to_www { (www, site.domain.clone()) } else { (site.domain.clone(), www) };
        model.hosts = vec![serves.clone(), redirects.clone()];
        model.host_redirect = Some(amira_miraserve::HostRedirect {
            hosts: vec![redirects],
            // {uri}: path and query, and no stray '?' without a query.
            target: format!("https://{serves}{}", if hr.keep_query { "{uri}" } else { "{path}" }),
            status: hr.status,
        });
    }
    // Absolute paths only: the panel's copies ([`usable_error_pages`] has
    // already dropped the ones that are gone). A relative path would be read
    // inside the account's home.
    model.error_pages = site.error_pages.iter().filter(|(_, p)| p.starts_with('/')).map(|(c, p)| (*c, p.clone())).collect();
    // MiraServe 39c87f3: on an owner-dir site an absolute error page must be
    // inside the account. Its copies are in <home>/.amira/error-pages/<site>/
    // (copy_error_pages); a copy still in the panel's folder (made before
    // the binary took owner-dir) is left out until the next refresh.
    // Plain HTTP (MiraServe 0.1.3): redirect with a certificate and HTTPS
    // forced, else serve. Whether the certificate is still VALID is settled
    // at the apply ([`settle_http`]): this function reads no files.
    if uses.http_serve {
        set_http(&mut model, site.cert.is_some() && site.key.is_some(), site.force_https);
    }
    if let Some(home) = &model.owner_dir {
        let before = model.error_pages.len();
        model.error_pages.retain(|_, p| p.starts_with(&format!("{home}/")));
        if model.error_pages.len() != before {
            tracing::warn!(site = %site.domain, "custom error pages are not used on MiraServe with owner-dir (the panel's copies are outside the account): the built-in pages answer");
        }
    }
    model
}

/// Drop every custom error page that MiraServe could not load — the copy is
/// missing, is not a plain file, is empty or too big, or the record still
/// has a path inside the account's home (written by an earlier build). The
/// site keeps serving with MiraServe's built-in page for that status; the
/// returned lines say so in the panel. A site is never left out for this.
pub fn usable_error_pages(rt: &Runtime, state: &mut State) -> Vec<String> {
    let mut warnings = Vec::new();
    for site in &mut state.sites {
        let own_dir = Path::new(&rt.cfg.error_pages_dir).join(&site.domain);
        let domain = site.domain.clone();
        // An owner-dir site's copies are in the account's home (written as
        // the account; the panel cannot look into the home): MiraServe
        // answers with its built-in page when one is gone.
        let home_dir = match &site.kind {
            StoredKind::Php { username, .. } if !username.is_empty() && !username.contains('/') => Some(home_pages_dir(&format!("/home/{username}"), &domain)),
            _ => None,
        };
        site.error_pages.retain(|code, path| {
            let p = Path::new(path.as_str());
            if home_dir.as_ref().is_some_and(|h| p.starts_with(h) && p.parent() == Some(Path::new(h.as_str()))) {
                return true;
            }
            let problem = if !p.starts_with(&own_dir) {
                Some("it is not a copy kept by the panel".to_owned())
            } else {
                match std::fs::symlink_metadata(p) {
                    Ok(m) if !m.file_type().is_file() => Some("the copy is not a plain file".to_owned()),
                    Ok(m) if m.len() == 0 => Some("the copy is empty".to_owned()),
                    Ok(m) if m.len() > MAX_ERROR_PAGE_BYTES => Some("the copy is too big".to_owned()),
                    Ok(_) => None,
                    Err(e) => Some(format!("the copy cannot be read ({e})")),
                }
            };
            match problem {
                None => true,
                Some(why) => {
                    warnings.push(format!("site {domain}: the custom page for error {code} is not used ({why}); visitors get the built-in page. Save the error page again to restore it."));
                    false
                }
            }
        });
    }
    warnings
}

/// The account's home when the site's error pages live there: the binary
/// takes `owner-dir` and the document root is in `/home/<user>/`.
fn in_home_pages(as_user: Option<&str>, docroot: &str) -> Option<String> {
    let user = as_user?;
    if user.is_empty() || user.contains('/') || user.starts_with('.') || !uses().owner_dir {
        return None;
    }
    let home = format!("/home/{user}");
    docroot.starts_with(&format!("{home}/")).then_some(home)
}

/// `<home>/.amira/error-pages/<site>/`: where an owner-dir site's error
/// pages are.
#[must_use]
pub fn home_pages_dir(home: &str, domain: &str) -> String {
    format!("{home}/.amira/error-pages/{domain}")
}

/// Write the pages into `<home>/.amira/error-pages/<site>/` as the account:
/// every folder opened without following a link (made 0755 when missing),
/// files 0644 through a temporary file and a rename; pages no longer
/// configured are removed. Returns status → absolute path.
async fn write_home_pages(user: &str, home: &str, domain: &str, pages: &[(u16, String, Vec<u8>)]) -> Result<BTreeMap<u16, String>, String> {
    use base64::Engine as _;
    use tokio::io::AsyncWriteExt as _;
    const WRITER: &str = r#"
import base64, json, os, stat, sys
home, site = sys.argv[1], sys.argv[2]
pages = json.load(sys.stdin)
def opendir(parent, name, make):
    if make:
        try:
            os.mkdir(name, 0o755, dir_fd=parent)
        except FileExistsError:
            pass
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    st = os.fstat(fd)
    if st.st_uid != os.geteuid() and make:
        sys.exit(name + " is not the account's own folder")
    return fd
try:
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    for part in home.strip("/").split("/"):
        nxt = opendir(fd, part, False); os.close(fd); fd = nxt
    for part in (".amira", "error-pages", site):
        nxt = opendir(fd, part, True); os.close(fd); fd = nxt
        os.fchmod(fd, 0o755)
    for name, data in pages.items():
        tmp = "." + name + ".tmp" + os.urandom(8).hex()
        f = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=fd)
        try:
            view = memoryview(base64.b64decode(data))
            while view:
                view = view[os.write(f, view):]
            os.fchmod(f, 0o644)
        finally:
            os.close(f)
        os.rename(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
    for entry in os.listdir(fd):
        if entry not in pages:
            st = os.stat(entry, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISDIR(st.st_mode):
                os.unlink(entry, dir_fd=fd)
except OSError as e:
    sys.exit(str(e.strerror or e))
"#;
    if domain.contains('/') || domain.starts_with('.') || domain.is_empty() {
        return Err("bad site name".to_owned());
    }
    let map: serde_json::Map<String, serde_json::Value> = pages.iter().map(|(_, name, bytes)| (name.clone(), serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(bytes)))).collect();
    let input = serde_json::Value::Object(map).to_string();
    // (An empty user: as the current user — tests.)
    let mut cmd = if user.is_empty() {
        tokio::process::Command::new("python3")
    } else {
        let mut c = tokio::process::Command::new("sudo");
        c.args(["--non-interactive", "-u", user, "--", "python3"]);
        c
    };
    cmd.args(["-I", "-c", WRITER, home, domain]);
    let mut child = cmd.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped()).spawn().map_err(|e| format!("could not run the writer: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.as_bytes()).await;
    }
    let out = child.wait_with_output().await.map_err(|e| format!("the writer failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().chars().take(300).collect());
    }
    let folder = home_pages_dir(home, domain);
    Ok(pages.iter().map(|(code, name, _)| (*code, format!("{folder}/{name}"))).collect())
}

/// Read a page out of an account's document root the way the account could:
/// as that user, with no symbolic link anywhere on the way, a plain file,
/// not empty, at most [`MAX_ERROR_PAGE_BYTES`]. `as_user: None` reads as the
/// current user (tests).
pub async fn read_tenant_page(as_user: Option<&str>, docroot: &str, url_path: &str) -> Result<Vec<u8>, String> {
    const READER: &str = r#"
import os, stat, sys
root, rel, cap = sys.argv[1], sys.argv[2], int(sys.argv[3])
real_root = os.path.realpath(root)
want = os.path.normpath(os.path.join(real_root, rel))
if not (want == real_root or want.startswith(real_root + os.sep)) or os.path.realpath(want) != want:
    sys.exit("the path is a symbolic link or leaves the website's folder")
try:
    fd = os.open(want, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
except OSError as e:
    sys.exit("the file cannot be opened (" + e.strerror + ")")
st = os.fstat(fd)
if not stat.S_ISREG(st.st_mode):
    sys.exit("it is not a plain file")
if st.st_size == 0:
    sys.exit("the file is empty")
if st.st_size > cap:
    sys.exit("the file is larger than %d KB" % (cap // 1024))
data = os.read(fd, cap + 1)
if len(data) == 0 or len(data) > cap:
    sys.exit("the file changed while it was read")
sys.stdout.buffer.write(data)
"#;
    let rel = url_path.trim_start_matches('/');
    if rel.is_empty() || rel.split('/').any(|s| s.is_empty() || s == "." || s == ".." || s.starts_with('.')) {
        return Err("the path must name a file inside the website's folder (no hidden files)".to_owned());
    }
    let cap = MAX_ERROR_PAGE_BYTES.to_string();
    let mut cmd = match as_user {
        Some(user) => {
            let mut c = tokio::process::Command::new("sudo");
            c.args(["--non-interactive", "-u", user, "--", "python3"]);
            c
        }
        None => tokio::process::Command::new("python3"),
    };
    let out = cmd.args(["-I", "-c", READER, docroot, rel, &cap]).stdin(std::process::Stdio::null()).output().await.map_err(|e| format!("could not read the file: {e}"))?;
    if out.status.success() && !out.stdout.is_empty() {
        Ok(out.stdout)
    } else {
        let why = String::from_utf8_lossy(&out.stderr);
        Err(why.lines().last().unwrap_or("the file could not be read").trim().chars().take(200).collect())
    }
}

/// Extension of the copy: MiraServe picks the content type from it.
fn page_extension(url_path: &str) -> &'static str {
    match url_path.rsplit('.').next().map(str::to_ascii_lowercase).as_deref() {
        Some("txt") => "txt",
        Some("json") => "json",
        Some("htm") => "htm",
        _ => "html",
    }
}

/// Copy the pages named in `sources` into the panel's folder for `domain`.
/// All or nothing: every page is read and checked first; nothing on disk
/// changes when one of them is refused. Returns status → copy path.
async fn copy_error_pages(
    rt: &Runtime,
    domain: &str,
    as_user: Option<&str>,
    docroot: &str,
    sources: &BTreeMap<u16, String>,
) -> Result<BTreeMap<u16, String>, AppError> {
    let mut staged = Vec::with_capacity(sources.len());
    for (code, url_path) in sources {
        let bytes = read_tenant_page(as_user, docroot, url_path)
            .await
            .map_err(|why| AppError::Validation(format!("Error page for {code} ({url_path}): {why}")))?;
        staged.push((*code, format!("{code}.{}", page_extension(url_path)), bytes));
    }
    // owner-dir sites (MiraServe 39c87f3): an absolute error page must be
    // inside the account. The copies go to a hidden folder the panel keeps
    // per site in the account's home, written AS the account:
    // the account may edit them — that only touches
    // its own site — and a deploy into the document root cannot delete them.
    if let Some(home) = in_home_pages(as_user, docroot) {
        let user = as_user.unwrap_or_default();
        let copies = write_home_pages(user, &home, domain, &staged).await.map_err(|why| AppError::Validation(format!("The error pages could not be copied into the account's folder: {why}")))?;
        let _ = tokio::fs::remove_dir_all(Path::new(&rt.cfg.error_pages_dir).join(domain)).await;
        return Ok(copies);
    }
    let folder = Path::new(&rt.cfg.error_pages_dir).join(domain);
    tokio::fs::create_dir_all(&folder).await.map_err(|e| AppError::Io(format!("{}: {e}", folder.display())))?;
    let mut copies = BTreeMap::new();
    for (code, name, bytes) in &staged {
        let dest = folder.join(name);
        let tmp = folder.join(format!(".{name}.tmp{}", std::process::id()));
        tokio::fs::write(&tmp, bytes).await.map_err(|e| AppError::Io(format!("{}: {e}", tmp.display())))?;
        tokio::fs::rename(&tmp, &dest).await.map_err(|e| AppError::Io(format!("{}: {e}", dest.display())))?;
        copies.insert(*code, dest.to_string_lossy().into_owned());
    }
    // Copies of pages that are no longer configured.
    if let Ok(mut rd) = tokio::fs::read_dir(&folder).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let path = entry.path().to_string_lossy().into_owned();
            if !copies.values().any(|c| *c == path) {
                let _ = tokio::fs::remove_file(entry.path()).await;
            }
        }
    }
    Ok(copies)
}

fn backend(rt: &Runtime) -> ProxySpec {
    long_lived(ProxySpec::local_app(rt.backend_port))
}

/// The names the panel's site block answers under (`localhost` aside):
/// its hostname, and the installer's `panel_hosts` only until it has one
/// (addresses stay). Pure.
fn panel_hosts(rt: &Runtime, panel: &PanelState) -> Vec<String> {
    let mut hosts: Vec<String> = Vec::new();
    for h in panel.hostname.iter().chain(&rt.cfg.panel_hosts).chain(&panel.local_hosts) {
        let h = h.to_ascii_lowercase();
        // Once the panel has its hostname, the installer's names (often a
        // guessed <host>.example.com) go: only addresses stay besides it.
        let is_address = h.parse::<std::net::IpAddr>().is_ok() || (h.starts_with('[') && h.ends_with(']'));
        if panel.hostname.as_deref().is_some_and(|name| name != h) && !is_address {
            continue;
        }
        // `panel_hosts` comes from the installer: host names, IPv4 addresses
        // and, since MiraServe cdfc7bc, IPv6 addresses in brackets. One bad
        // entry must not cost the panel its site block.
        if h != "localhost" && !hosts.contains(&h) && render::check_hostname(&h).is_ok() {
            hosts.push(h);
        }
    }
    hosts
}

/// The names MiraServe serves the panel under now ([`panel_site`]), for the
/// panel's own checks (passkeys); `None` when MiraServe's runtime or its
/// panel record is not there.
pub async fn served_panel_hosts() -> Option<Vec<String>> {
    served_panel_hosts_in(runtime()?).await
}

/// [`served_panel_hosts`] for `rt`. Unlike the configuration writer (which
/// starts a missing `panel.json` from scratch), a missing or unreadable
/// record is `None` here: what MiraServe serves then is not known, so no
/// name is trusted.
async fn served_panel_hosts_in(rt: &Runtime) -> Option<Vec<String>> {
    let panel: PanelState = match read_json_checked(&Path::new(&rt.cfg.state_dir).join("panel.json")).await {
        Ok(Some(panel)) => panel,
        Ok(None) => {
            tracing::warn!("MiraServe's panel record is missing");
            return None;
        }
        Err(e) => {
            tracing::warn!(error = %e, "MiraServe's panel record cannot be read");
            return None;
        }
    };
    let panel = PanelState { local_hosts: crate::services::local_addrs::ipv6_site_names(), ..panel };
    Some(panel_hosts(rt, &panel).into_iter().filter(|h| h != "localhost").collect())
}

/// The panel itself: the frontend build, the API (with its WebSockets and
/// the MCP stream), OAuth discovery and the open terminal sessions.
#[must_use]
pub fn panel_site(rt: &Runtime, state: &State) -> SiteModel {
    let mut hosts = panel_hosts(rt, &state.panel);
    if hosts.is_empty() {
        hosts.push("localhost".to_owned());
    }
    let mut site = SiteModel::new(PANEL_SITE, hosts, SiteKind::Static { root: rt.cfg.frontend_dir.clone(), spa_fallback: true });
    // Its own pair always (MiraServe b774d34: another site's certificate is
    // never the fallback): the panel's, or the placeholder before the wizard.
    site.tls = tls(state.panel.cert.as_ref(), state.panel.key.as_ref()).or_else(|| placeholder(rt));
    for pattern in ["/api/*", "/.well-known/*", "/register", "/authorize", "/token"] {
        site.proxy_routes.push(ProxyRoute { pattern: pattern.to_owned(), proxy: backend(rt), headers: Vec::new() });
    }
    // Open terminal and code editor sessions. The route's prefix holds the
    // session's secret and is removed before the request is forwarded
    // (`strip-prefix`, MiraServe e9131dd): the program listens at `/` on a
    // loopback port and never sees — or shows in `ps` — the secret.
    let mut tools: Vec<&StoredTool> = state.terminals.iter().collect();
    tools.sort_by_key(|t| t.port);
    // A wrong or ended session address must be 404, not the panel's page
    // (the single-page fallback answered 200 to anything): the open
    // sessions pass, everything else below /terminal/ and /code/ is refused.
    // `/terminal` itself is the panel's Terminal page and is not touched.
    let mut open = Vec::new();
    for tool in tools {
        // Terminals only: a code-server record left from before 1.29 gets
        // no route (the editor needs an origin of its own).
        if tool.kind != "terminal" {
            continue;
        }
        let Some(path) = tool.path() else { continue };
        let mut proxy = long_lived(ProxySpec::local_app(tool.port));
        proxy.strip_prefix = true;
        // A terminal (ttyd) answers in an opaque origin and sets no cookie
        // on the panel's name, whatever answers on the session's port
        // (Nginx does the same in the session's block).
        let headers = if path.starts_with("/terminal/") { terminal_headers() } else { Vec::new() };
        site.proxy_routes.push(ProxyRoute { pattern: format!("{path}/*"), proxy, headers });
        open.push(amira_miraserve::RewriteRule::new(&format!("^{}(?:/|$)", amira_miraserve::render::regex_literal(&path)), amira_miraserve::RewriteAction::Pass));
    }
    // (MiraServe takes 200 rules per site; far more sessions than a server
    // ever has open would leave the old behaviour rather than no panel.)
    if open.len() <= 150 {
        site.rewrites = open;
        site.rewrites.push(amira_miraserve::RewriteRule::new("^/(?:terminal|code)/.", amira_miraserve::RewriteAction::Deny { status: 404 }));
    }
    site
}

/// The install's self-signed placeholder pair.
fn placeholder(rt: &Runtime) -> Option<TlsPair> {
    (!rt.cfg.default_cert.is_empty() && !rt.cfg.default_key.is_empty()).then(|| TlsPair { cert: rt.cfg.default_cert.clone(), key: rt.cfg.default_key.clone() })
}

/// Amira Webmail on `webmail.<domain>`: the same frontend build, and only
/// the webmail, branding and health API paths.
#[must_use]
pub fn webmail_site(rt: &Runtime, state: &State) -> Option<SiteModel> {
    let host = state.panel.webmail_host.as_ref()?.to_ascii_lowercase();
    let mut hosts = vec![host];
    // Webmail on `mail.<panel hostname>` too (webmail only
    // on webmail./mail.). Not when a site or the
    // panel already answers on that name. `mail.<site>` stays the mail
    // protocols' name (no webmail there, as on Nginx).
    if let Some(mail) = state.panel.hostname.as_deref().map(|h| format!("mail.{}", h.to_ascii_lowercase())) {
        let taken = hosts.contains(&mail)
            || state.panel.hostname.as_deref() == Some(mail.as_str())
            || state.sites.iter().any(|s| s.domain.eq_ignore_ascii_case(&mail) || format!("www.{}", s.domain).eq_ignore_ascii_case(&mail));
        if !taken && safe_name(&mail).is_ok() {
            hosts.push(mail);
        }
    }
    let mut site = SiteModel::new(WEBMAIL_SITE, hosts, SiteKind::Static { root: rt.cfg.frontend_dir.clone(), spa_fallback: true });
    site.tls = tls(state.panel.cert.as_ref(), state.panel.key.as_ref()).or_else(|| placeholder(rt));
    for pattern in ["/api/v1/webmail/*", "/api/v1/branding", "/api/v1/branding/*", "/api/v1/health"] {
        site.proxy_routes.push(ProxyRoute { pattern: pattern.to_owned(), proxy: backend(rt), headers: Vec::new() });
    }
    Some(site)
}

#[must_use]
pub fn server_model(rt: &Runtime, trusted_proxies: &[String]) -> ServerModel {
    let mut main = Listener::https(":443");
    if rt.cfg.http3 {
        main.protocols.insert(0, Protocol::H3);
    }
    let mut listeners = vec![main, Listener::http_redirect(":80")];
    if let Some(port) = rt.cfg.panel_port.filter(|p| *p != 443 && *p != 80) {
        listeners.push(Listener::https(&format!(":{port}")));
    }
    ServerModel {
        listeners,
        // The self-signed certificate of the install: what a site answers
        // with until it has its own.
        default_tls: Some(TlsPair { cert: rt.cfg.default_cert.clone(), key: rt.cfg.default_key.clone() }),
        sandbox: Sandbox {
            user: None,
            group: None,
            landlock: rt.cfg.landlock,
            seccomp: Seccomp::Strict,
            read_trees: if rt.cfg.landlock { read_trees(rt) } else { Vec::new() },
            socket_trees: if rt.cfg.landlock { rt.cfg.socket_trees.clone() } else { Vec::new() },
        },
        limits: Limits {
            max_body_bytes: Some(rt.cfg.max_body_mb.clamp(1, 1024) * 1024 * 1024),
            max_connections: None,
            max_connections_per_ip: None,
            // MiraServe refuses very wide ranges; such an entry is dropped
            // (visitors behind it are then seen with the proxy's address).
            trusted_proxies: trusted_proxies.iter().filter(|c| render::trusted_proxy_problem(c).is_none()).cloned().collect(),
        },
        allow_docroots: Vec::new(),
        pqc_hybrid: true,
        upstream_response_timeout_secs: Some(120),
        min_response_rate_bps: Some(rt.cfg.min_response_rate_bps.max(1024)),
        tls12: rt.cfg.tls12,
        // MiraServe 1a77e01+: the HTTP-01 answers for every host from the
        // server block (the per-site route is then not written: build()).
        acme_webroot: uses().acme_webroot.then(|| rt.cfg.acme_webroot.clone()),
        // Set by build() when a hosted site names a list.
        deny_list_exempt: None,
    }
}

/// Security controls stored for sites that the configuration would NOT carry
/// with these features: visitor lists, passwords,
/// rules with file tests, header changes, the server's block list, and any
/// control for one folder. Writing the configuration anyway would make them
/// silently public; the caller refuses instead. One line per kind and site.
#[must_use]
pub fn unrepresentable(state: &State, u: amira_miraserve::features::Features, lists_wanted: bool) -> Vec<String> {
    let mut out = Vec::new();
    for s in state.sites.iter().filter(|s| s.enabled) {
        if !u.file_tests && s.rewrites.iter().any(|r| r.if_file || r.if_regular_file) {
            out.push(format!("{}: rewrite rules with file tests", s.domain));
        }
        if !u.headers && !s.headers.is_empty() {
            out.push(format!("{}: response header changes", s.domain));
        }
        if !s.access.is_empty() && (!u.access || s.access.keys().any(|k| !k.trim_matches('/').is_empty())) {
            out.push(format!("{}: visitor address lists", s.domain));
        }
        if !s.protected.is_empty() && (!u.basic_auth || s.protected.iter().any(|p| !p.folder.trim_matches('/').is_empty())) {
            out.push(format!("{}: password protection", s.domain));
        }
    }
    if !u.access && !state.panel.blocklist.is_empty() {
        out.push("every site: the IP block list".to_owned());
    }
    // Address lists and Bot Protection's refusal rules (MiraServe 0.1.11+)
    // are stored: a binary that does not take them — or a probe that could
    // not be made — never drops them from the configuration. Only the kill
    // switch (`deny_lists = false`, `lists_wanted` false) leaves them out on
    // purpose; a switch to an older MiraServe clears them (its loss was
    // accepted first).
    if lists_wanted && !u.deny_list && !state.panel.guard.is_empty() {
        out.push("every site: the IP block lists and Bot Protection rules (address lists)".to_owned());
    }
    out
}

/// The installed MiraServe could not be asked what it supports (its probe
/// failed): NO configuration is written from the defaults that stand in for
/// it — they would drop plain-HTTP serving, the ACME webroot, the access
/// lines of an older MiraServe and more. MiraServe keeps the configuration
/// it runs; the caller's change is owed or refused (try again).
pub fn refuse_unknown_features() -> Result<(), AppError> {
    if RUNTIME.get().is_none() {
        return Ok(());
    }
    let _ = uses();
    if probe_failed() {
        tracing::error!("MiraServe configuration NOT written: the installed MiraServe could not be asked what it supports");
        return Err(AppError::Unavailable(
            "The web server configuration is NOT written: the installed MiraServe could not be asked what it supports (is the temporary folder full?). The running configuration stays; try again.".to_owned(),
        ));
    }
    Ok(())
}

/// [`unrepresentable`] as the refusal of an apply.
fn refuse_unrepresentable(state: &State) -> Result<(), AppError> {
    let lost = unrepresentable(state, uses(), RUNTIME.get().is_some_and(|rt| rt.cfg.deny_lists));
    if lost.is_empty() {
        return Ok(());
    }
    let failed = probe_failed();
    tracing::error!(controls = %lost.join("; "), probe_failed = failed, "MiraServe configuration NOT written: it would drop stored security controls");
    Err(AppError::Conflict(format!(
        "The web server configuration is NOT written: {} stored security control(s) (visitor lists, passwords, protective rules) would be dropped — {}. The running configuration stays. The administrator finds the list in the panel's log.",
        lost.len(),
        if failed { "the installed MiraServe could not be asked what it supports (is the temporary folder full?); try again" } else { "the installed MiraServe (or the experimental switch) does not support them" }
    )))
}

/// `[web.miraserve] owner_dir = true` asks for every tenant root to stay
/// inside its account. A binary that cannot combine owner-dir with the ACME
/// answers (no server-level `acme-webroot`, or no owner-dir) would serve
/// the sites WITHOUT that protection. So the configuration is not written.
/// `None`: nothing to refuse. Pure.
#[must_use]
pub fn owner_dir_refusal(asked: bool, uses: amira_miraserve::features::Features, probe_failed: bool) -> Option<String> {
    if !asked || uses.owner_dir {
        return None;
    }
    Some(if probe_failed {
        "The web server configuration is NOT written: [web.miraserve] owner_dir = true asks for every site's files to stay inside its account, and the installed MiraServe could not be asked what it supports (is the temporary folder full?); try again. The running configuration stays.".to_owned()
    } else {
        "The web server configuration is NOT written: [web.miraserve] owner_dir = true asks for every site's files to stay inside its account, and the installed MiraServe cannot do that safely (it needs owner-dir together with the server-level acme-webroot: MiraServe 0.1.2 or later). Install MiraServe 0.1.2 or later, or remove owner_dir from solo.toml. The running configuration stays.".to_owned()
    })
}

fn refuse_unsafe_owner_dir(rt: &Runtime) -> Result<(), AppError> {
    match owner_dir_refusal(rt.cfg.owner_dir, uses(), probe_failed()) {
        None => Ok(()),
        Some(why) => {
            tracing::error!("MiraServe configuration NOT written: owner_dir = true cannot be honoured by the installed binary");
            Err(AppError::Conflict(why))
        }
    }
}

/// The full model: panel first (it owns its hostnames), webmail, hosted
/// sites in name order, then the temporary ACME names.
#[must_use]
/// MiraServe 0.1.2 streams a PHP answer above 32 MiB, holding one worker of
/// the pool until the visitor has it: a pool may stream half of its
/// `pm.max_children` at once (at least one), so downloads never take every
/// worker. Without a readable pool size: 1.
#[must_use]
pub fn streamed_answers_for(max_children: Option<i32>) -> u32 {
    max_children.and_then(|n| u32::try_from(n / 2).ok()).unwrap_or(0).max(1)
}

/// The route timeout of a PHP site: its own `max_execution_time` (0 = no
/// limit), never below Nginx's 60 s the sites had before (PHP does not count
/// the time a script waits on I/O; MiraServe 0.1.2 answers 504 when the
/// first 32 MiB take longer than the route timeout), at most MiraServe's 300 s.
#[must_use]
pub fn php_route_timeout(max_execution_time: Option<u32>) -> u32 {
    match max_execution_time {
        Some(0) => 300,
        Some(n) => n.clamp(60, 300),
        None => 60,
    }
}

/// `max_execution_time` of a PHP ini text: the last plain `max_execution_time
/// = N` (a site's [PATH=…] section or php.ini). None when there is none.
#[must_use]
pub fn ini_max_execution_time(ini: &str) -> Option<u32> {
    ini.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.starts_with([';', '#']) {
                return None;
            }
            let (k, v) = l.split_once('=')?;
            // An inline `; comment`.
            let v = v.split(';').next().unwrap_or("").trim().trim_matches('"');
            (k.trim() == "max_execution_time").then(|| v.parse::<u32>().ok()).flatten()
        })
        .last()
}

/// The two numbers of a PHP site's route, from the files that set them: the
/// pool's `pm.max_children` (/etc/php/X.Y/fpm/pool.d/<user>.conf) and
/// `max_execution_time` (the site's PHP ini, else the version's php.ini).
/// Read at every apply, so a pool resize, a plan change or a PHP setting is
/// carried at the next apply (php/nginx call one after each pool write).
fn php_route_facts(m: &mut SiteModel, site: &StoredSite, streamed: bool) {
    let StoredKind::Php { username, php_version, .. } = &site.kind else { return };
    let SiteKind::Php { fastcgi_timeout_secs, max_streamed_answers, .. } = &mut m.kind else { return };
    let read = |p: String| std::fs::read_to_string(p).ok();
    let met = read(crate::services::php::site_ini_path(php_version, &site.domain.to_ascii_lowercase()))
        .and_then(|t| ini_max_execution_time(&t))
        .or_else(|| read(format!("/etc/php/{php_version}/fpm/php.ini")).and_then(|t| ini_max_execution_time(&t)));
    *fastcgi_timeout_secs = Some(php_route_timeout(met));
    if streamed {
        let children = read(crate::services::nginx::php_fpm_pool_path(username, php_version)).and_then(|t| crate::services::nginx::pool_size_of(&t).0);
        *max_streamed_answers = Some(streamed_answers_for(children));
    }
}

/// The `http` node of a hosted site (owner decision for Solo 1.29 with
/// MiraServe 0.1.3): `redirect` when the site has its own valid certificate
/// AND HTTPS is forced; else `serve` — with `credentials` when the whole
/// site has a password (without it MiraServe answers such a site 403 over
/// plain HTTP). Pure.
#[must_use]
pub fn http_for(secure: bool, force_https: bool, password: bool) -> amira_miraserve::HttpMode {
    if secure && force_https {
        amira_miraserve::HttpMode::Redirect
    } else {
        amira_miraserve::HttpMode::Serve { credentials: password }
    }
}

/// Write [`http_for`] into the model. A site without a valid certificate of
/// its own also sends the names that only redirect (`www`) to `http://`:
/// `https://` would show the placeholder's certificate error.
fn set_http(m: &mut SiteModel, secure: bool, force_https: bool) {
    m.http = Some(http_for(secure, force_https, m.guard.basic_auth.is_some()));
    if !secure {
        if let Some(hr) = &mut m.host_redirect {
            if let Some(rest) = hr.target.strip_prefix("https://") {
                hr.target = format!("http://{rest}");
            }
        }
    }
}

/// A site written with `http` whose certificate is not usable after all
/// (expired at `now`, or not carried to MiraServe): `serve`, as a site
/// without one. Never the other way round: a site that serves stays so.
fn settle_http(m: &mut SiteModel, usable: bool) {
    if m.http.is_some() && !usable {
        set_http(m, false, false);
    }
}

/// After the certificates were given to MiraServe: a site whose own one
/// could not be carried answers with the placeholder, so it serves plain
/// HTTP instead of redirecting to a certificate error.
fn settle_carried(sites: &mut [SiteModel]) {
    for m in sites.iter_mut() {
        let usable = m.tls.is_some();
        settle_http(m, usable);
    }
}

/// When the first certificate of a redirecting site expires (Unix seconds;
/// `i64::MAX`: none): the process monitor reloads then, so the site serves
/// plain HTTP again instead of redirecting to an expired certificate.
static NEXT_HTTP_FLIP: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(i64::MAX);

/// The certificate's end of validity (Unix seconds). `None`: not readable
/// or not a certificate — then the helper decides at the apply.
fn cert_not_after(path: &str) -> Option<i64> {
    let text = std::fs::read_to_string(path).ok()?;
    let pem = pem::parse(text.as_bytes()).ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(pem.contents()).ok()?;
    Some(cert.validity().not_after.to_datetime().unix_timestamp())
}

/// A certificate expired while its site redirected plain HTTP: a reload is
/// due ([`NEXT_HTTP_FLIP`]). Called by the process monitor.
pub fn http_flip_due() {
    let now = chrono::Utc::now().timestamp();
    if NEXT_HTTP_FLIP.load(std::sync::atomic::Ordering::Relaxed) <= now {
        NEXT_HTTP_FLIP.store(i64::MAX, std::sync::atomic::Ordering::Relaxed);
        tracing::info!("MiraServe: a site's certificate expired; it serves plain HTTP again (reload)");
        schedule_reload();
    }
}

/// [`settle_http`] for the expiry of each site's certificate: the sites
/// that serve because theirs expired, and when the next one expires.
fn settle_expiry(sites: &mut [SiteModel], not_after: impl Fn(&str) -> Option<i64>, now: i64) -> i64 {
    let mut next = i64::MAX;
    for m in sites.iter_mut() {
        if m.http.is_none() {
            continue;
        }
        let Some(end) = m.tls.as_ref().and_then(|t| not_after(&t.cert)) else { continue };
        if end <= now {
            settle_http(m, false);
        } else if m.http == Some(amira_miraserve::HttpMode::Redirect) {
            next = next.min(end);
        }
    }
    next
}

pub fn build(rt: &Runtime, state: &State, trusted_proxies: &[String]) -> (ServerModel, Vec<SiteModel>, PanelPaths) {
    let mut sites = vec![panel_site(rt, state)];
    sites.extend(webmail_site(rt, state));
    let mut hosted: Vec<&StoredSite> = state.sites.iter().filter(|s| s.enabled).collect();
    hosted.sort_by(|a, b| a.domain.cmp(&b.domain));
    let u = uses();
    let lists = u.deny_list;
    let switched_off = lists_switched_off();
    let mut named_lists = false;
    sites.extend(hosted.into_iter().map(|s| {
        let mut m = site_model_with(s, &state.lbs, u);
        php_route_facts(&mut m, s, u.streamed_answers);
        if lists {
            with_guard(&mut m, &state.panel.guard, &s.domain);
            named_lists |= !m.deny_lists.is_empty();
        }
        // The `access` lines of a release before address lists stay until
        // the first apply of the lists retires them (set_guard clears them
        // in the same write): an upgrade never serves a moment without them.
        // (The kill switch: nothing at all.)
        if u.access && !state.panel.blocklist.is_empty() && !switched_off {
            with_blocklist(&mut m, &state.panel.blocklist);
        }
        with_guard_paths(&mut m, state.panel.guard_paths.get(&s.domain).map(Vec::as_slice).unwrap_or_default(), lists);
        m
    }));
    if !lists && !state.panel.guard.is_empty() {
        tracing::error!("MiraServe address lists are stored but the installed MiraServe does not take them (or [web.miraserve] deny_lists = false): they are not written");
    }
    // Plain HTTP: a site whose certificate has expired serves (only hosted
    // sites have an `http` node; the panel's own redirect).
    let next = settle_expiry(&mut sites, cert_not_after, chrono::Utc::now().timestamp());
    NEXT_HTTP_FLIP.store(next, std::sync::atomic::Ordering::Relaxed);
    let server_webroot = uses().acme_webroot;
    let extra = {
        let taken: Vec<&String> = sites.iter().flat_map(|s| &s.hosts).collect();
        acme_site(&state.panel.acme_hosts, &taken, &rt.cfg.acme_webroot)
    };
    sites.extend(extra);
    // With the server-level ACME webroot (MiraServe 1a77e01+) no site gets the
    // per-site challenge route and its pass rule.
    let panel = PanelPaths { suspended_root: Some(rt.cfg.suspended_root.clone()), acme_webroot: (!server_webroot).then(|| rt.cfg.acme_webroot.clone()) };
    let mut server = server_model(rt, trusted_proxies);
    // The exempt list only beside a deny list (it holds loopback and the
    // panel's probe address, so a list never refuses the server itself).
    if named_lists {
        server.deny_list_exempt.clone_from(&state.panel.guard.exempt);
    }
    (server, sites, panel)
}

// ── commands ────────────────────────────────────────────────────────────────

fn applier(rt: &Runtime, server: &ServerModel) -> Applier {
    let c = &rt.cfg;
    let as_user = |args: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = if c.run_as.is_empty() { Vec::new() } else { vec!["sudo".into(), "-n".into(), "-u".into(), c.run_as.clone()] };
        v.push(c.binary.clone());
        v.extend(args.iter().map(|a| (*a).to_owned()));
        v
    };
    Applier {
        config_path: PathBuf::from(&c.config_path),
        commands: Commands {
            check: as_user(&["check", "--strict", "--fs", "--format", "json"]),
            // MiraServe 013bc91+: the JSON answer names quarantined sites
            // and an unacknowledged reload (asked once more).
            reload: if uses().reload_json { as_user(&["reload", "--format", "json", "--pid-file", &c.pid_file, "--config"]) } else { as_user(&["reload", "--pid-file", &c.pid_file, "--config"]) },
            // Through the root helper (crate::sudo: `sudo -n rootfs systemctl
            // restart miraserve`), like every root systemctl of the panel.
            restart: std::iter::once("sudo".to_owned())
                .chain(crate::sudo::rewrite_strs(&["-n", "systemctl", "restart", c.unit.as_str()]).into_iter().map(|a| a.to_string_lossy().into_owned()))
                .collect(),
            is_active: vec!["systemctl".into(), "is-active".into(), "--quiet".into(), c.unit.clone()],
        },
        accepted_warnings: accepted_warnings(server),
        file_mode: 0o640,
        // One fixed name: the sudo rule allows `check` on this file only.
        candidate_path: Some(PathBuf::from(&c.config_path).with_file_name("candidate.kdl")),
    }
}

/// Warnings of `miraserve check --strict` the panel lives with: Landlock off
/// (W003, only when switched off), Cloudflare's wide ranges as trusted
/// proxies (W022), and W005 — a load balancer backend on another machine
/// over plain HTTP, which is what the Nginx product does too.
fn accepted_warnings(server: &ServerModel) -> Vec<String> {
    let mut codes = amira_miraserve::panel_accepted_warnings(server.sandbox.landlock, !server.limits.trusted_proxies.is_empty());
    codes.push("W005".to_owned());
    // W002: TLS 1.2 is accepted server-wide (the owner's choice for hosting).
    if server.tls12 {
        codes.push("W002".to_owned());
    }
    // W023 (MiraServe 5d6bccf): a custom error page it cannot load — it
    // serves its built-in page instead. The panel already drops such pages
    // and shows the warning; never a reason to leave a site out.
    codes.push("W023".to_owned());
    // W026 (cc8d68f, also without --fs): a tenant site MiraServe isolates
    // (its roots leave owner-dir) answers 503 on its own; W024/W027: a users
    // file problem of one protected site. One site's problem must never block
    // the configuration of every other site: accepted here, and the W026
    // sites are shown offline (site_problem).
    for code in ["W024", "W026", "W027"] {
        codes.push(code.to_owned());
    }
    // W032 (MiraServe 0.1.3): a site with a whole-site password served over
    // plain HTTP (`http "serve" credentials=#true`, see `http_for`). That is
    // the owner's decision for sites without a certificate or with HTTPS not
    // forced; without accepting it, every such site would be left out.
    codes.push("W032".to_owned());
    codes
}

/// Response headers of a terminal session's route.
fn terminal_headers() -> Vec<amira_miraserve::model::HeaderChange> {
    use amira_miraserve::model::{HeaderAction, HeaderChange};
    vec![
        HeaderChange { action: HeaderAction::Remove, name: "Set-Cookie".to_owned(), value: String::new() },
        HeaderChange {
            action: HeaderAction::Set,
            name: "Content-Security-Policy".to_owned(),
            value: "sandbox allow-scripts allow-forms allow-modals allow-downloads".to_owned(),
        },
        // As on Nginx.
        HeaderChange { action: HeaderAction::Set, name: "Referrer-Policy".to_owned(), value: "no-referrer".to_owned() },
        HeaderChange { action: HeaderAction::Set, name: "X-Frame-Options".to_owned(), value: "DENY".to_owned() },
    ]
}

/// The variant's root helper (certificates, users files).
#[must_use]
pub fn cert_helper() -> String {
    RUNTIME.get().map_or_else(|| "/usr/local/lib/amira-solo/miraserve-cert".to_owned(), |rt| rt.cfg.cert_helper.clone())
}

/// Whether a switch holds its lock (tests can say no).
fn switch_lock_held() -> bool {
    if cfg!(test) {
        return false;
    }
    let held = crate::services::webserver::switch_in_progress();
    if held {
        tracing::info!("a switch between the web servers is running: the MiraServe configuration is written, not activated (the switch starts MiraServe)");
    }
    held
}

fn trusted() -> Vec<String> {
    crate::services::real_ip::web_server_trusted(&crate::services::real_ip::current())
}

/// Name of a site's folder in `cert_dir`. The panel's own blocks share one.
fn cert_name(site_id: &str) -> String {
    match site_id {
        PANEL_SITE | WEBMAIL_SITE => "_panel".to_owned(),
        other => other.to_owned(),
    }
}

/// `(inode, size, mtime)` of a file: a renewed or re-uploaded file differs.
fn file_stamp(path: &str) -> Option<(u64, u64, i64, i64)> {
    use std::os::unix::fs::MetadataExt as _;
    let m = std::fs::metadata(path).ok()?;
    Some((m.ino(), m.len(), m.mtime(), m.mtime_nsec()))
}

/// MiraServe does not start as root like Nginx, so it cannot read the keys
/// the panel keeps 0600. The root helper COPIES a certificate and its key
/// into a root-owned folder (`cert_dir`, root:miraserve) after checking that
/// they are a certificate and the key that belongs to it; the configuration
/// names only the copies. Nothing is granted on the panel's own files.
///
/// Returns the copy's paths, or why the helper refused. A copy is made again
/// only when a source file changed (inode, size or time) since the last one.
type Stamp = Option<(u64, u64, i64, i64)>;
/// Copies made since the panel started: `(name, cert, key, stamps)` and
/// the generation the helper published for them.
static CERT_COPIES: std::sync::Mutex<Vec<((String, String, String, Stamp, Stamp), TlsPair)>> = std::sync::Mutex::new(Vec::new());

/// `cert=<path>` / `key=<path>` of the helper (every
/// install is a generation of its own; the configuration names it, so
/// MiraServe reads one pair). Both must be in the site's folder.
fn generation_of(stdout: &str, cert_dir: &str, name: &str) -> Option<TlsPair> {
    let field = |k: &str| stdout.lines().find_map(|l| l.strip_prefix(k)).map(str::to_owned);
    let (cert, key) = (field("cert=")?, field("key=")?);
    let folder = format!("{cert_dir}/{name}/g");
    let gen_of = |p: &str| p.strip_prefix(&folder).and_then(|r| r.split_once('/')).map(|(g, f)| (g.to_owned(), f.to_owned()));
    match (gen_of(&cert), gen_of(&key)) {
        (Some((g1, f1)), Some((g2, f2))) if g1 == g2 && g1.len() == 20 && g1.bytes().all(|b| b.is_ascii_digit()) && f1 == "fullchain.pem" && f2 == "privkey.pem" => Some(TlsPair { cert, key }),
        _ => None,
    }
}

/// The panel's certificate folder: the helper reads only from here.
const SSL_DIR: &str = "/opt/amira-solo/ssl";

/// The name the helper knows a pair by (it takes ONLY that name
/// and finds the files itself): `_default` for the panel's placeholder
/// (`ssl/panel.crt` + `panel.key`), `<name>` for `ssl/certs/<name>/`.
/// A pair anywhere else has no copy for MiraServe.
fn helper_name(pair: &TlsPair) -> Option<String> {
    if pair.cert == format!("{SSL_DIR}/panel.crt") && pair.key == format!("{SSL_DIR}/panel.key") {
        return Some("_default".to_owned());
    }
    let name = pair.cert.strip_prefix(&format!("{SSL_DIR}/certs/"))?.strip_suffix("/fullchain.pem")?;
    let host_ok = !name.is_empty() && name.len() <= 253 && name.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
    (host_ok && pair.key == format!("{SSL_DIR}/certs/{name}/privkey.pem")).then(|| name.to_owned())
}

/// What one reload did, captured by that reload under the configuration
/// lock: proof for the caller (the SSL renewer) that a certificate it wrote
/// is live, without consulting any state another operation may change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyOutcome {
    /// This call activated a configuration: a real apply (not a dry run,
    /// not write-only, not deferred, not held by a switch) that succeeded
    /// with the panel's own site accepted.
    pub activated: bool,
    /// Source certificates (normalised paths) some consumer of which could
    /// not get a copy in this apply: it kept its earlier copy.
    pub copy_failed: std::collections::HashSet<String>,
}

impl ApplyOutcome {
    /// A reload that is not MiraServe's (Nginx re-reads the files itself).
    #[must_use]
    pub fn activated() -> Self {
        Self { activated: true, copy_failed: std::collections::HashSet::new() }
    }

    /// Whether the certificate at `cert_path` is what the web server now
    /// serves for its consumers.
    #[must_use]
    pub fn loaded(&self, cert_path: &str) -> bool {
        self.activated && !self.copy_failed.contains(&crate::sudo::normalize_path(cert_path))
    }
}

/// The sources at least one consumer failed to copy, from one apply's
/// (source, copied) results: a later consumer's success does not undo
/// another's failure.
fn failed_sources(results: &[(String, bool)]) -> Vec<String> {
    let mut failed: Vec<String> = Vec::new();
    for (source, copied) in results {
        let source = crate::sudo::normalize_path(source);
        if !copied && !failed.contains(&source) {
            failed.push(source);
        }
    }
    failed
}

async fn install_cert(rt: &Runtime, _site: &str, pair: &TlsPair) -> Result<TlsPair, String> {
    let done = &CERT_COPIES;
    if rt.cfg.run_as.is_empty() {
        // Tests and unprivileged runs: no helper, the server reads the sources.
        return Ok(pair.clone());
    }
    let Some(name) = helper_name(pair) else {
        return Err("the certificate is not in the panel's certificate folder (ssl/certs/<name>/), so MiraServe cannot get a copy".to_owned());
    };
    let name = name.as_str();
    let entry = (name.to_owned(), pair.cert.clone(), pair.key.clone(), file_stamp(&pair.cert), file_stamp(&pair.key));
    if entry.3.is_some() && entry.4.is_some() {
        if let Some(copy) = done.lock().ok().and_then(|d| d.iter().find(|(e, _)| *e == entry).map(|(_, c)| c.clone())) {
            return Ok(copy);
        }
    }
    let out = tokio::process::Command::new("sudo")
        .args(["-n", &rt.cfg.cert_helper, "install", name])
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .map_err(|e| format!("the certificate helper could not be run: {e}"))?;
    if out.status.success() {
        let Some(copy) = generation_of(&String::from_utf8_lossy(&out.stdout), &rt.cfg.cert_dir, name) else {
            return Err("the certificate helper did not name the copy it made (an older helper? install the panel again)".to_owned());
        };
        if let Ok(mut done) = done.lock() {
            done.retain(|d| d.0 .0 != name);
            done.push((entry, copy.clone()));
        }
        Ok(copy)
    } else {
        let why = String::from_utf8_lossy(&out.stderr);
        Err(why.lines().last().unwrap_or("the certificate was refused").trim().trim_start_matches("refused: ").chars().take(300).collect())
    }
}

/// Point every certificate of the model at its copy. A certificate the
/// helper refuses costs the site its own certificate (it answers with the
/// placeholder), never the site: the returned lines say so in the panel.
/// The second list: the certificates that could NOT be carried at all (the
/// site, or the server's placeholder, would answer with another one). A
/// conversion fails on any. The third: the source certificates some
/// consumer could not get a copy of ([`failed_sources`]); nothing is
/// published, the caller decides.
async fn install_certs(rt: &Runtime, server: &mut ServerModel, sites: &mut [SiteModel]) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut lost = Vec::new();
    // (source, copied) of every consumer in this apply.
    let mut results: Vec<(String, bool)> = Vec::new();
    if let Some(pair) = server.default_tls.clone() {
        let installed = install_cert(rt, "_default", &pair).await;
        results.push((pair.cert.clone(), installed.is_ok()));
        match installed {
            Ok(copy) => server.default_tls = Some(copy),
            Err(why) => {
                warnings.push(format!("the placeholder certificate could not be installed: {why}"));
                lost.push(format!("the server's placeholder certificate: {why}"));
            }
        }
    }
    for site in sites.iter_mut() {
        let Some(pair) = site.tls.clone() else { continue };
        let installed = install_cert(rt, &cert_name(&site.id), &pair).await;
        results.push((pair.cert.clone(), installed.is_ok()));
        match installed {
            Ok(copy) => site.tls = Some(copy),
            Err(why) => {
                // The helper replaces a copy only with a pair it accepted,
                // so an earlier copy of this site is still whole: keep it
                // (a renewal that went wrong must not cost the certificate).
                let name = helper_name(&pair).unwrap_or_else(|| cert_name(&site.id));
                let earlier = CERT_COPIES.lock().ok().and_then(|d| d.iter().find(|c| c.0 .0 == name).map(|c| c.1.clone()));
                if let Some(copy) = earlier {
                    warnings.push(format!("site {}: the new certificate was refused ({why}); the site keeps the certificate it had", site.id));
                    site.tls = Some(copy);
                } else {
                    warnings.push(format!("site {}: its certificate is not used ({why}); it answers with the server's placeholder certificate", site.id));
                    lost.push(format!("site {}: {why}", site.id));
                    site.tls = None;
                }
            }
        }
    }
    (warnings, lost, failed_sources(&results))
}

fn apply_error(e: ApplyError) -> AppError {
    match e {
        ApplyError::Activate { ref message, restored, .. } if message.starts_with(amira_miraserve::apply::START_FAILED) => {
            // The service, not the file: say its state (start limit, failed…).
            let state = std::process::Command::new("systemctl")
                .args(["show", "-p", "ActiveState,SubState,Result", "--value", &rt().map(|r| r.cfg.unit.clone()).unwrap_or_else(|_| "miraserve".into())])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).split_whitespace().collect::<Vec<_>>().join("/"))
                .unwrap_or_default();
            tracing::error!(message, restored, state, "MiraServe could not be started or reloaded");
            // The user sees why — without the
            // command's own output (paths) — not "system command failed".
            AppError::Unavailable(format!(
                "MiraServe could not be started or reloaded (service state: {}). The new configuration had passed its check; the previous configuration {}. Try again in a minute; if it stays, the administrator finds the reason with: journalctl -u miraserve -n 30",
                if state.is_empty() { "unknown" } else { &state },
                if restored { "was put back" } else { "could not be put back" }
            ))
        }
        ApplyError::Activate { ref message, restored, ref blamed, .. } => {
            tracing::error!(message, restored, ?blamed, "MiraServe refused the new configuration");
            AppError::SystemCommand(e.to_string())
        }
        other => AppError::SystemCommand(other.to_string()),
    }
}

/// Check ONE site block with MiraServe before its record is saved.
async fn precheck(rt: &'static Runtime, site: &StoredSite) -> Result<(), AppError> {
    let state = load_state(rt).await;
    let mut one = State { sites: vec![site.clone()], ..State::default() };
    let _ = usable_error_pages(rt, &mut one);
    let mut model = site_model(&one.sites[0], &state.lbs);
    // With the server's block list, the address lists, the refusal rules and
    // the guard's denied paths, as the real apply builds it (a site's rules
    // that fit alone may not fit with them).
    let u = uses();
    if u.deny_list {
        with_guard(&mut model, &state.panel.guard, &site.domain);
    }
    if u.access && !state.panel.blocklist.is_empty() && !lists_switched_off() {
        with_blocklist(&mut model, &state.panel.blocklist);
    }
    with_guard_paths(&mut model, state.panel.guard_paths.get(&site.domain).map(Vec::as_slice).unwrap_or_default(), u.deny_list);
    // A certificate that is not a certificate with its own key is refused
    // here, before anything is saved.
    if let Some(pair) = model.tls.clone() {
        let copy = install_cert(rt, &cert_name(&model.id), &pair).await.map_err(|why| AppError::Validation(format!("The certificate of {} cannot be used: {why}", site.domain)))?;
        model.tls = Some(copy);
    }
    let mut server = server_model(rt, &trusted());
    if !model.deny_lists.is_empty() {
        server.deny_list_exempt.clone_from(&state.panel.guard.exempt);
    }
    if let Some(pair) = server.default_tls.clone() {
        if let Ok(copy) = install_cert(rt, "_default", &pair).await {
            server.default_tls = Some(copy);
        }
    }
    // With the server-level ACME webroot (MiraServe 1a77e01+) no site gets the
    // per-site challenge route and its pass rule.
    let panel = PanelPaths { suspended_root: Some(rt.cfg.suspended_root.clone()), acme_webroot: (!uses().acme_webroot).then(|| rt.cfg.acme_webroot.clone()) };
    let applier = applier(rt, &server);
    let verdict = tokio::task::spawn_blocking(move || applier.check_site(&server, &model, &panel))
        .await
        .map_err(|e| AppError::Internal(format!("web server check task failed: {e}")))?
        .map_err(apply_error)?;
    verdict.map_err(|failure| AppError::Validation(format!("MiraServe refused the configuration of {}: {}", site.domain, failure.reasons.join("; "))))
}

/// Refuse to write a configuration that would drop a site whose record
/// exists but cannot be read.
fn refuse_unreadable(state: &State) -> Result<(), AppError> {
    if state.unreadable.is_empty() {
        return Ok(());
    }
    // The files are named in the log (for the administrator); the answer
    // names none — they may be another account's sites.
    tracing::error!(files = %state.unreadable.join("; "), "web server records cannot be read: the configuration is not written");
    Err(AppError::Conflict(format!(
        "{} web server record(s) cannot be read, so the configuration is NOT written (it would drop those sites). The administrator finds them in the panel's log (journalctl -u amira-solo) and gives them back to the panel's user (owner amira, mode 0600).",
        state.unreadable.len()
    )))
}

async fn run_apply(rt: &'static Runtime, force_reload: bool, dry_run: bool) -> Result<ApplyOutcome, AppError> {
    // An apply is a change: the maintenance lock, shared. While a
    // switch runs the panel only writes the file (below) — that is the
    // panel's own start, not a change.
    let _maintenance = if dry_run || switch_lock_held() { crate::services::maintenance::Held::none() } else { crate::services::maintenance::shared().await? };
    let mut state = load_state(rt).await;
    refuse_unreadable(&state)?;
    if let Err(e) = refuse_unknown_features() {
        // Owed: the minute task makes this apply again once MiraServe
        // answers its probe ([`activate_pending`]) — a certificate, redirect
        // or page saved meanwhile is not left unserved.
        if !dry_run {
            PENDING_ACTIVATION.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        return Err(e);
    }
    refuse_unrepresentable(&state)?;
    refuse_unsafe_owner_dir(rt)?;
    // A custom error page that is gone costs the page, never the site.
    let warnings = usable_error_pages(rt, &mut state);
    for w in &warnings {
        tracing::warn!("MiraServe: {w}");
    }
    let (mut server, mut sites, panel) = build(rt, &state, &trusted());
    let mut warnings = warnings;
    let (cert_warnings, _, copy_failed) = install_certs(rt, &mut server, &mut sites).await;
    settle_carried(&mut sites);
    for w in &cert_warnings {
        tracing::error!("MiraServe: {w}");
    }
    warnings.extend(cert_warnings);
    let applier = applier(rt, &server);
    // While a switch between the web servers runs, the switch alone starts
    // and stops MiraServe: the panel (restarted by the switch) only writes the
    // file. (An apply right after the switch started MiraServe — before
    // systemd calls it active — would restart it.)
    let held_by_switch = !write_only() && !dry_run && switch_lock_held();
    let write_only = write_only() || held_by_switch;
    // Written but not activated because a switch held its lock: activated
    // once the switch is over ([`activate_pending`], the process monitor).
    // Set when the switch holds its lock; cleared only by an apply that
    // ACTIVATED the configuration (below) — never by a dry run or a failed
    // attempt, so a failed activation is retried.
    if held_by_switch {
        PENDING_ACTIVATION.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    let result = tokio::task::spawn_blocking(move || {
        if dry_run {
            applier.dry_run(&server, &sites, &panel).map(|rejected| (rejected, None, Vec::new()))
        } else if write_only {
            // (Action::Unchanged: the file is on disk, the server was not touched.)
            applier.write(&server, &sites, &panel).map(|o| (o.rejected, Some(o.action), o.warnings))
        } else {
            applier.apply(&server, &sites, &panel, force_reload).map(|o| (o.rejected, Some(o.action), o.warnings))
        }
    })
    .await
    .map_err(|e| AppError::Internal(format!("web server apply task failed: {e}")))?;
    let (rejected, action, site_warnings) = match result {
        Ok(r) => r,
        Err(e) => {
            // An activation that failed put the previous file back: that is
            // what runs.
            if !dry_run && !write_only {
                note_live_config(&rt.cfg.config_path);
            }
            return Err(apply_error(e));
        }
    };
    if !dry_run && !write_only {
        PENDING_ACTIVATION.store(false, std::sync::atomic::Ordering::SeqCst);
        // What the panel's loopback probes need now ([`live_probe_needs`]).
        note_live_config(&rt.cfg.config_path);
        if action.is_some() {
            drain_cert_removals(rt).await;
        }
    }
    // What MiraServe itself warns about for a site it serves — above all a
    // document root that is gone: the site answers 503 until it is back.
    // Only W023 is news for the owner; the others are the panel's own
    // choices (W005: a load balancer's backends over plain HTTP).
    let isolated: Vec<String> = site_warnings
        .iter()
        .filter(|w| w.id != PANEL_SITE && w.id != WEBMAIL_SITE)
        .filter_map(|w| {
            let r: Vec<&str> = w.reasons.iter().map(String::as_str).filter(|r| r.starts_with("W026")).collect();
            (!r.is_empty()).then(|| format!("{}: {}", w.id, r.join("; ")))
        })
        .collect();
    for i in &isolated {
        tracing::error!(site = %i, "MiraServe isolates a site (W026): it answers 503");
        warnings.push(format!("site {i} — MiraServe isolates it (it answers 503 until this is fixed)"));
    }
    if action.is_some() {
        if let Ok(mut slot) = ISOLATED_SITES.write() {
            *slot = isolated;
        }
    }
    for w in &site_warnings {
        let reasons: Vec<&str> = w.reasons.iter().map(String::as_str).filter(|r| r.starts_with("W023")).collect();
        if reasons.is_empty() || w.id == PANEL_SITE || w.id == WEBMAIL_SITE {
            continue;
        }
        tracing::warn!(site = %w.id, reasons = %reasons.join("; "), "MiraServe: warning for a site");
        warnings.push(format!("site {}: {}", w.id, reasons.join("; ")));
    }
    for r in &rejected {
        tracing::error!(site = %r.id, reasons = %r.reasons.join("; "), "MiraServe: site left out of the configuration");
    }
    if let Some(action) = action {
        if action == amira_miraserve::Action::Restarted {
            // Every open connection was cut: this must be visible.
            tracing::warn!(rejected = rejected.len(), "MiraServe was RESTARTED to apply the configuration (it was not running, or a listener / sandbox setting changed)");
        } else if action == amira_miraserve::Action::RestartedOnRequest {
            // The reload was refused until a restart (a system file MiraServe
            // read at start was replaced, e.g. by an operating-system update).
            tracing::warn!(rejected = rejected.len(), "MiraServe asked for a restart to load the configuration (a system file it reads at start was replaced); it was restarted once and runs the new configuration");
        } else {
            tracing::debug!(?action, rejected = rejected.len(), "MiraServe configuration applied");
        }
        if let Ok(mut slot) = REJECTED.write() {
            *slot = rejected.iter().map(ToString::to_string).collect();
        }
        // MiraServe 013bc91+ (reload --format json): sites it quarantined
        // answer 503 — said to the customer, not only in a log.
        let mut warnings = warnings;
        let quarantined = amira_miraserve::apply::take_quarantined();
        for q in &quarantined {
            tracing::error!(site = %q, "MiraServe quarantined a site: it answers 503");
            warnings.push(format!("site {q} — MiraServe set it aside (it answers 503 until this is fixed)"));
        }
        if let Ok(mut slot) = QUARANTINED_SITES.write() {
            *slot = quarantined;
        }
        if let Ok(mut slot) = WARNINGS.write() {
            *slot = warnings;
        }
    }
    // The panel's own block must never be the one left out.
    if let Some(panel_failure) = rejected.iter().find(|r| r.id == PANEL_SITE) {
        return Err(AppError::SystemCommand(format!("MiraServe refused the panel's own site: {}", panel_failure.reasons.join("; "))));
    }
    Ok(ApplyOutcome { activated: !dry_run && !write_only, copy_failed: copy_failed.into_iter().collect() })
}

// ── the `services::nginx` counterpart ───────────────────────────────────────

/// `nginx::create_server_block`: a PHP/static site. `ssl_*` as given.
pub async fn create_site(domain: &str, username: &str, php_version: &str, ssl_cert: Option<&str>, ssl_key: Option<&str>, docroot: &str) -> Result<(), AppError> {
    let rt = rt()?;
    let domain = safe_name(domain)?;
    let _guard = config_lock().await?;
    let site = StoredSite {
        domain: domain.clone(),
        kind: StoredKind::Php { username: username.to_owned(), php_version: php_version.to_owned(), docroot: docroot.to_owned() },
        cert: ssl_cert.map(str::to_owned),
        key: ssl_key.map(str::to_owned),
        enabled: true,
        suspended: false,
        front_controllers: Vec::new(),
        wordpress: false,
        spa: false,
        error_pages: BTreeMap::new(),
        error_page_sources: BTreeMap::new(), redirects: Vec::new(), host_redirect: None, regex_redirects: Vec::new(), rewrites: Vec::new(), hotlink: None,
        headers: Vec::new(), access: BTreeMap::new(), protected: Vec::new(), force_https: true,
    };
    precheck(rt, &site).await?;
    save_site(rt, &site).await
}

/// `nginx::regenerate_server_block`: what is not given is kept (certificate,
/// document root); a site that proxies an app stays a proxy unless a
/// document root is given.
pub async fn regenerate_site(domain: &str, username: &str, php_version: &str, docroot_override: Option<&str>, ssl_cert: Option<&str>, ssl_key: Option<&str>) -> Result<(), AppError> {
    let rt = rt()?;
    let domain = safe_name(domain)?;
    let _guard = config_lock().await?;
    let existing = load_site(rt, &domain).await?;
    let (cert, key) = match (ssl_cert, ssl_key) {
        (Some(c), Some(k)) => (Some(c.to_owned()), Some(k.to_owned())),
        _ => existing.as_ref().map_or((None, None), |e| (e.cert.clone(), e.key.clone())),
    };
    let kind = match (existing.as_ref().map(|e| &e.kind), docroot_override) {
        (Some(StoredKind::Proxy { port }), None) => StoredKind::Proxy { port: *port },
        (prev, over) => StoredKind::Php {
            username: username.to_owned(),
            php_version: php_version.to_owned(),
            docroot: over.map(str::to_owned).or_else(|| match prev {
                Some(StoredKind::Php { docroot, .. }) => Some(docroot.clone()),
                _ => None,
            })
            .unwrap_or_else(|| format!("{}/{username}/public_html/{domain}", rt.home_base)),
        },
    };
    let site = match existing {
        // The redirect policy is the domain's own (`domains.force_https`):
        // a new certificate does not change it.
        Some(e) => StoredSite { kind, cert, key, ..e },
        None => StoredSite { domain, kind, cert, key, enabled: true, suspended: false, front_controllers: Vec::new(), wordpress: false, spa: false, error_pages: BTreeMap::new(), error_page_sources: BTreeMap::new(), redirects: Vec::new(), host_redirect: None, regex_redirects: Vec::new(), rewrites: Vec::new(), hotlink: None, headers: Vec::new(), access: BTreeMap::new(), protected: Vec::new(), force_https: true },
    };
    precheck(rt, &site).await?;
    save_site(rt, &site).await
}

/// `nginx::create_proxy_server_block`: the domain serves an app on a port.
/// The certificate is kept when none is given.
pub async fn create_proxy_site(domain: &str, upstream_port: u16, ssl_cert: Option<&str>, ssl_key: Option<&str>) -> Result<(), AppError> {
    let rt = rt()?;
    let domain = safe_name(domain)?;
    let _guard = config_lock().await?;
    let existing = load_site(rt, &domain).await?;
    let (cert, key) = match (ssl_cert, ssl_key) {
        (Some(c), Some(k)) => (Some(c.to_owned()), Some(k.to_owned())),
        _ => existing.as_ref().map_or((None, None), |e| (e.cert.clone(), e.key.clone())),
    };
    let site = StoredSite {
        domain,
        kind: StoredKind::Proxy { port: upstream_port },
        cert,
        key,
        enabled: true,
        suspended: existing.as_ref().is_some_and(|e| e.suspended),
        front_controllers: Vec::new(),
        wordpress: false,
        spa: false,
        error_pages: BTreeMap::new(),
        error_page_sources: BTreeMap::new(),
        // The Redirects page belongs to the domain, not to what serves it.
        redirects: existing.as_ref().map(|e| e.redirects.clone()).unwrap_or_default(),
        host_redirect: existing.as_ref().and_then(|e| e.host_redirect.clone()),
        regex_redirects: existing.as_ref().map(|e| e.regex_redirects.clone()).unwrap_or_default(),
        // Rules from a .htaccess are about files: a site that now proxies an app has none.
        rewrites: Vec::new(),
        hotlink: existing.as_ref().and_then(|e| e.hotlink.clone()),
        headers: existing.as_ref().map(|e| e.headers.clone()).unwrap_or_default(),
        access: existing.as_ref().map(|e| e.access.clone()).unwrap_or_default(),
        protected: existing.as_ref().map(|e| e.protected.clone()).unwrap_or_default(),
        force_https: existing.as_ref().is_none_or(|e| e.force_https),
    };
    precheck(rt, &site).await?;
    save_site(rt, &site).await
}

/// `nginx::delete_server_block`.
pub async fn delete_site(domain: &str) -> Result<(), AppError> {
    let rt = rt()?;
    let domain = safe_name(domain)?;
    let _guard = config_lock().await?;
    if !rt.cfg.run_as.is_empty() {
        let _ = tokio::process::Command::new("sudo").args(["-n", &rt.cfg.cert_helper, "remove", &domain]).output().await;
        // And its users file in /etc/miraserve/auth.
        let users = async {
            use tokio::io::AsyncWriteExt as _;
            let mut child = tokio::process::Command::new("sudo")
                .args(["-n", &rt.cfg.cert_helper, "auth-remove"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(format!("site {domain}\n").as_bytes()).await?;
            }
            child.wait().await
        };
        if let Err(e) = tokio::time::timeout(std::time::Duration::from_secs(30), users).await.unwrap_or_else(|_| Err(std::io::Error::other("timed out"))) {
            tracing::warn!(domain, error = %e, "the site's users file was not removed");
        }
    }
    match tokio::fs::remove_file(dir(rt, "sites").join(format!("{domain}.json"))).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(AppError::Io(format!("remove site record {domain}: {e}"))),
    }
    // The guard's denied paths, address lists and refusal rules of the site
    // go with it (the next apply of the lists rebuilds the rest: a
    // surviving alias loses what it carried from this site).
    if let Ok(mut p) = load_panel(rt).await {
        let lists = p.guard.sites.remove(&domain).is_some();
        let rules = p.guard.rules_site.remove(&domain).is_some();
        if p.guard_paths.remove(&domain).is_some() || lists || rules {
            if let Err(e) = write_json(&Path::new(&rt.cfg.state_dir).join("panel.json"), &p).await {
                tracing::warn!(domain, error = %e, "the site's guard paths were not removed from the panel record");
            }
        }
    }
    // The copies the running configuration still names: removed after the
    // next applies.
    queue_cert_removal(&domain).await;
    Ok(())
}

/// Change one record; `Ok(false)` when the site has none.
async fn update_site(domain: &str, change: impl FnOnce(&mut StoredSite)) -> Result<bool, AppError> {
    let rt = rt()?;
    let domain = safe_name(domain)?;
    let _guard = config_lock().await?;
    let Some(mut site) = load_site(rt, &domain).await? else { return Ok(false) };
    let before = site.clone();
    change(&mut site);
    if site != before {
        save_site(rt, &site).await?;
    }
    Ok(true)
}

/// The site's certificate was removed: it answers with the placeholder.
pub async fn clear_certificate(domain: &str) -> Result<(), AppError> {
    update_site(domain, |s| {
        s.cert = None;
        s.key = None;
    })
    .await
    .map(|_| ())
}

/// HTTPS forced or not (`domains.force_https`; MiraServe 0.1.3): the record
/// is SET to the row's value (never compared with what the caller saw), so
/// a save puts a drifted record right. Only the record: the caller applies
/// (repair_site). No record: nothing to do.
pub async fn set_force_https(domain: &str, on: bool) -> Result<(), AppError> {
    update_site(domain, |s| s.force_https = on).await.map(|_| ())
}

/// The installed MiraServe serves a site over plain HTTP (0.1.3): HTTPS
/// can be turned off, and a site without a certificate is not a loss.
#[must_use]
pub fn plain_http() -> bool {
    uses().http_serve
}

/// `nginx::suspend_server_block` / `unsuspend_server_block`.
pub async fn set_suspended(domain: &str, suspended: bool) -> Result<(), AppError> {
    update_site(domain, |s| s.suspended = suspended).await.map(|_| ())
}

/// `nginx::enable_site` / `disable_site`.
pub async fn set_enabled(domain: &str, enabled: bool) -> Result<(), AppError> {
    match update_site(domain, |s| s.enabled = enabled).await? {
        true => Ok(()),
        false if enabled => Err(AppError::NotFound),
        false => Ok(()),
    }
}

/// The "everything that is not a file goes to index.php" rule
/// (`services::front_controller`) and the WordPress preset. Returns whether
/// the record changed.
pub async fn set_apps(domain: &str, front_controllers: Vec<String>, wordpress: bool) -> Result<bool, AppError> {
    let rt = rt()?;
    let name = safe_name(domain)?;
    let before = load_site(rt, &name).await?;
    update_site(domain, |s| {
        s.front_controllers = front_controllers;
        s.wordpress = wordpress;
    })
    .await?;
    Ok(before != load_site(rt, &name).await?)
}

/// The single-page-app fallback (`services::deploy_upload`).
pub async fn set_spa(domain: &str, on: bool) -> Result<(), AppError> {
    update_site(domain, |s| s.spa = on).await.map(|_| ())
}

/// The loopback port the site's record proxies to, if it is a proxy site
/// (services::site_backends).
pub async fn proxy_port_of(domain: &str) -> Option<u16> {
    let rt = rt().ok()?;
    let name = safe_name(domain).ok()?;
    match load_site(rt, &name).await.ok()??.kind {
        StoredKind::Proxy { port } => Some(port),
        _ => None,
    }
}

#[must_use]
pub async fn has_spa(domain: &str) -> bool {
    let Ok(rt) = rt() else { return false };
    let Ok(domain) = safe_name(domain) else { return false };
    peek_site(rt, &domain).await.is_some_and(|s| s.spa)
}

/// The single-page-app fallback in `domain`'s record, read on an Nginx
/// server too (the records folder): a switch back to Nginx carries it
/// (`webserver::switch`). `None`: the site has no record. A record that
/// cannot be read is an error, never "off".
pub async fn recorded_spa(domain: &str) -> Result<Option<bool>, AppError> {
    let domain = safe_name(domain)?;
    let Some(base) = records_dir() else { return Ok(None) };
    recorded_spa_in(base, &domain).await
}

async fn recorded_spa_in(base: &Path, domain: &str) -> Result<Option<bool>, AppError> {
    read_json_checked::<StoredSite>(&base.join("sites").join(format!("{domain}.json")))
        .await
        .map(|s| s.map(|s| s.spa))
        .map_err(|e| AppError::Internal(format!("the web server record of {domain} cannot be read: {e}")))
}

/// `nginx_includes::write_redirects`: `(source, target, status, is_regex)`
/// with exact paths. The Redirects page itself goes through
/// [`set_redirect_rules`]; this is what is left for a caller that only
/// knows the Nginx form (and for clearing: an empty list). The www redirect
/// of the site is kept as it is.
pub async fn set_redirects(domain: &str, redirects: &[(String, String, u16, bool)]) -> Result<(), AppError> {
    if redirects.iter().any(|(_, _, _, is_regex)| *is_regex) {
        return Err(AppError::Validation(
            "Redirects with a regular expression: not available with MiraServe yet. Use an exact path, a folder or the whole site.".to_owned(),
        ));
    }
    let routes = redirects.iter().map(|(source, target, status, _)| (source.clone(), target.clone(), *status)).collect();
    let existing = match rt() {
        Ok(rt) => match safe_name(domain) {
            Ok(name) => load_site(rt, &name).await?,
            Err(_) => None,
        },
        Err(_) => None,
    };
    let www = existing.as_ref().and_then(|s| s.host_redirect.as_ref()).map(|h| (h.to_www, h.status, h.keep_query));
    let regex = existing.map(|s| s.regex_redirects).unwrap_or_default();
    set_redirect_rules(domain, routes, www, regex).await
}

/// The Redirects page. `routes`: `(pattern, target, status)` in MiraServe's
/// form — an exact path (`/old`), a folder (`/old/*`, target with `{rest}`)
/// or the whole site (`/*`). `www`: `(to_www, status, keep_query)` when one
/// of the site's two names only redirects to the other. `regex`: redirects
/// with a regular expression, as rewrite rules (MiraServe c5628d1). The site
/// block with the new redirects is checked by MiraServe before the record
/// is saved: a refused redirect answers 422 and changes nothing.
pub async fn set_redirect_rules(domain: &str, routes: Vec<(String, String, u16)>, www: Option<(bool, u16, bool)>, regex: Vec<amira_miraserve::RewriteRule>) -> Result<(), AppError> {
    let rt = rt()?;
    let domain = safe_name(domain)?;
    let _guard = config_lock().await?;
    let nothing = routes.is_empty() && www.is_none() && regex.is_empty();
    let Some(mut site) = load_site(rt, &domain).await? else {
        return if nothing { Ok(()) } else { Err(AppError::NotFoundMsg(format!("{domain} has no web server record yet"))) };
    };
    let wanted: Vec<StoredRedirect> = routes.into_iter().map(|(source, target, status)| StoredRedirect { source, target, status }).collect();
    let wanted_www = www.map(|(to_www, status, keep_query)| StoredHostRedirect { to_www, status, keep_query });
    if site.redirects == wanted && site.host_redirect == wanted_www && site.regex_redirects == regex {
        return Ok(());
    }
    site.redirects = wanted;
    site.host_redirect = wanted_www;
    site.regex_redirects = regex;
    if !nothing {
        precheck(rt, &site).await?;
    }
    save_site(rt, &site).await
}

/// Custom error pages (`services::error_pages`): status → URL path of a file
/// in the document root (`/errors/404.html`).
///
/// Each page is read as the account's user (no symbolic link, plain file,
/// size cap) and COPIED into the panel's own folder; the record and the KDL
/// file name only the copy. A page that cannot be read refuses the whole
/// call with 422 and changes nothing — no half-saved record.
pub async fn set_error_pages(domain: &str, pages: &[(u16, String)]) -> Result<(), AppError> {
    let rt = rt()?;
    let domain = safe_name(domain)?;
    let _guard = config_lock().await?;
    let Some(mut site) = load_site(rt, &domain).await? else {
        return if pages.is_empty() { Ok(()) } else { Err(AppError::NotFoundMsg(format!("{domain} has no web server record yet"))) };
    };
    let sources: BTreeMap<u16, String> = pages.iter().map(|(code, path)| (*code, path.clone())).collect();
    if sources.is_empty() {
        let _ = tokio::fs::remove_dir_all(Path::new(&rt.cfg.error_pages_dir).join(&domain)).await;
        site.error_pages.clear();
        site.error_page_sources.clear();
        return save_site(rt, &site).await;
    }
    let StoredKind::Php { username, docroot, .. } = &site.kind else {
        return Err(AppError::Validation("Custom error pages need a website with files; this domain serves an app.".to_owned()));
    };
    let as_user = (!rt.cfg.run_as.is_empty()).then_some(username.as_str());
    site.error_pages = copy_error_pages(rt, &domain, as_user, docroot, &sources).await?;
    site.error_page_sources = sources;
    save_site(rt, &site).await
}

/// Bring the copies up to date with the pages in the document roots (the
/// account edited its 404 page). Best effort: a page that can no longer be
/// read keeps its last copy.
async fn refresh_error_pages(rt: &Runtime) {
    for mut site in read_dir_json::<StoredSite>(&dir(rt, "sites")).await {
        if site.error_page_sources.is_empty() {
            continue;
        }
        let StoredKind::Php { username, docroot, .. } = &site.kind else { continue };
        let as_user = (!rt.cfg.run_as.is_empty()).then_some(username.as_str());
        match copy_error_pages(rt, &site.domain, as_user, docroot, &site.error_page_sources).await {
            Ok(copies) if copies != site.error_pages => {
                site.error_pages = copies;
                let _ = save_site(rt, &site).await;
            }
            Ok(_) => {}
            Err(e) => tracing::debug!(site = %site.domain, error = %e, "custom error pages not refreshed; the last copies stay"),
        }
    }
}

/// `nginx::write_upstream_block`.
pub async fn write_lb(name: &str, backends: &[(String, u16, Option<u32>)], algorithm: &str) -> Result<(), AppError> {
    write_lb_record(name, None, backends, algorithm).await
}

/// A load balancer of `domain` (services::load_balancer: id-named
/// upstream). Empty `backends`: parked, the site answers 502.
pub async fn write_lb_for(domain: &str, name: &str, backends: &[(String, u16, Option<u32>)], algorithm: &str) -> Result<(), AppError> {
    let domain = safe_name(domain)?;
    write_lb_record(name, Some(domain), backends, algorithm).await
}

/// Whether a load balancer record of this name exists.
pub async fn lb_exists(name: &str) -> bool {
    let (Ok(rt), Ok(name)) = (rt(), safe_name(name)) else { return false };
    tokio::fs::metadata(dir(rt, "lb").join(format!("{name}.json"))).await.is_ok()
}

async fn write_lb_record(name: &str, domain: Option<String>, backends: &[(String, u16, Option<u32>)], algorithm: &str) -> Result<(), AppError> {
    let rt = rt()?;
    let name = safe_name(name)?;
    if algorithm == "ip_hash" {
        return Err(super::unsupported("lb_ip_hash"));
    }
    let _guard = config_lock().await?;
    let file = dir(rt, "lb").join(format!("{name}.json"));
    let health = read_json_checked::<StoredLb>(&file)
        .await
        .map_err(|e| AppError::Internal(format!("the load balancer's record cannot be read: {e}")))?
        .and_then(|old| old.health);
    let lb = StoredLb { name: name.clone(), backends: backends.iter().map(|(host, port, weight)| (format!("{host}:{port}"), weight.unwrap_or(1))).collect(), algorithm: algorithm.to_owned(), health, domain };
    write_json(&file, &lb).await
}

/// The load balancer's health check as set in the panel (`None`: off).
pub async fn set_lb_health(name: &str, health: Option<StoredHealth>) -> Result<(), AppError> {
    let rt = rt()?;
    let name = safe_name(name)?;
    let _guard = config_lock().await?;
    let file = dir(rt, "lb").join(format!("{name}.json"));
    let Some(mut lb) = read_json_checked::<StoredLb>(&file)
        .await
        .map_err(|e| AppError::Internal(format!("the load balancer's record cannot be read: {e}")))?
    else {
        return Ok(());
    };
    lb.health = health;
    write_json(&file, &lb).await
}

/// `nginx::remove_upstream_block`.
pub async fn remove_lb(name: &str) -> Result<(), AppError> {
    let rt = rt()?;
    let name = safe_name(name)?;
    let _guard = config_lock().await?;
    let _ = tokio::fs::remove_file(dir(rt, "lb").join(format!("{name}.json"))).await;
    Ok(())
}

/// A terminal (`terminal`) or code editor (`codeserver`) session under the
/// panel; see [`StoredTool`]. Returns the URL path of the session.
pub async fn add_terminal(port: u16, token: &str, kind: &str) -> Result<String, AppError> {
    // Only a terminal: code-server would run on the panel's origin
    // (defense in depth behind the routes' check).
    if kind != "terminal" {
        return Err(super::unsupported("code_server"));
    }
    let rt = rt()?;
    let tool = StoredTool { port, token: token.to_owned(), kind: kind.to_owned() };
    let path = tool.path().ok_or_else(|| AppError::Internal("the session token or type cannot be used in a web server route".to_owned()))?;
    let _guard = config_lock().await?;
    write_json(&dir(rt, "terminal").join(format!("{port}.json")), &tool).await?;
    Ok(path)
}

/// The rewrite rules a site got from its `.htaccess` files (services::htaccess).
/// MiraServe checks the site block with them before the record is saved: a
/// refused rule set answers 422 and the site keeps the rules it had.
pub async fn set_rewrites(domain: &str, rules: Vec<amira_miraserve::RewriteRule>) -> Result<(), AppError> {
    let rt = rt()?;
    let domain = safe_name(domain)?;
    let _guard = config_lock().await?;
    let Some(mut site) = load_site(rt, &domain).await? else {
        return if rules.is_empty() { Ok(()) } else { Err(AppError::NotFoundMsg(format!("{domain} has no web server record yet"))) };
    };
    if site.rewrites == rules {
        return Ok(());
    }
    if !rules.is_empty() && matches!(site.kind, StoredKind::Proxy { .. }) {
        return Err(AppError::Validation("This domain serves an app through a proxy: .htaccess rules are about files and are not applied".to_owned()));
    }
    site.rewrites = rules;
    if !site.rewrites.is_empty() {
        precheck(rt, &site).await?;
    }
    save_site(rt, &site).await
}

/// The server-wide blocklist in front of a site's own visitor list: one
/// `deny` line per address. A site whose own list does not end with a
/// decision lets everything else through (no line matches: allowed).
pub fn with_blocklist(model: &mut SiteModel, blocklist: &[String]) {
    let mut list: Vec<amira_miraserve::AccessRule> = blocklist.iter().map(|c| amira_miraserve::AccessRule { allow: false, source: c.clone() }).collect();
    list.append(&mut model.guard.access);
    model.guard.access = list;
}

/// The address lists and refusal rules of the IP blocklists and Bot
/// Protection on a hosted site (never the panel's own): its `deny-list`
/// lines, and the refusal rules in front of its own rewrite rules.
pub fn with_guard(model: &mut SiteModel, guard: &crate::services::ip_filters::GuardRefs, domain: &str) {
    model.deny_lists = guard.lists_for(domain);
    let mut rules = guard.rules_for(domain);
    if !rules.is_empty() {
        rules.append(&mut model.rewrites);
        model.rewrites = rules;
    }
}

/// The AI Security Guard's denied paths of a site as refusal rules (403)
/// in front of its rewrite rules: exactly the file, or a folder and
/// everything below it. `labels`: MiraServe 0.1.11+ names them in the
/// access log (`deny="rewrite:guard-<n>"`). Only paths
/// `amira_guard::exposure::safe_url_path` accepts.
pub fn with_guard_paths(model: &mut SiteModel, paths: &[String], labels: bool) {
    if paths.is_empty() {
        return;
    }
    let mut rules: Vec<amira_miraserve::RewriteRule> = guard_path_rules(paths, labels);
    rules.append(&mut model.rewrites);
    model.rewrites = rules;
}

/// [`with_guard_paths`]'s rules. Pure.
#[must_use]
pub fn guard_path_rules(paths: &[String], labels: bool) -> Vec<amira_miraserve::RewriteRule> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for p in paths {
        let Some(ctx) = amira_guard::exposure::deny_context(p) else { continue };
        let Some(pattern) = ctx.strip_prefix("exp:") else { continue };
        if !seen.insert(pattern.to_owned()) {
            continue;
        }
        let mut r = amira_miraserve::RewriteRule::new(pattern, amira_miraserve::RewriteAction::Deny { status: 403 });
        if labels {
            r.label = Some(format!("guard-{}", out.len() + 1));
        }
        out.push(r);
    }
    out
}

/// Most paths the AI Security Guard denies on one site.
pub const MAX_GUARD_PATHS: usize = 20;

/// The hosted sites whose rewrite block MiraServe would not take with
/// `state` (the panel's own rules, the site's and the guard's): site id ->
/// (its number of rewrite rules when that is the reason, the message). A
/// suspended site is counted in its unsuspended form — the rules come back
/// with it. Such a site would be left out of the configuration, so a change
/// that causes it is refused ([`newly_over`]).
fn over_rule_cap(rt: &Runtime, state: &State) -> BTreeMap<String, (Option<usize>, String)> {
    // Rendered as MiraServe gets it: with the rules the renderer adds itself
    // (hidden paths, the ACME pass) and every length check.
    let (_, sites, panel) = build(rt, state, &trusted());
    sites
        .into_iter()
        .filter(|m| m.id != PANEL_SITE && m.id != WEBMAIL_SITE)
        .filter_map(|mut m| {
            m.suspended = false;
            render::render_site(&m, &panel).err().map(|e| {
                let msg = e.to_string();
                (m.id.clone(), (rule_count_of(&msg), format!("{} ({msg})", m.id)))
            })
        })
        .collect()
}

/// The number of rewrite rules a render error names ("<n> rewrite rules:
/// MiraServe takes at most ..."), if it is about that. Pure.
fn rule_count_of(msg: &str) -> Option<usize> {
    let at = msg.find(" rewrite rules:")?;
    msg[..at].rsplit(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

/// The sites of `after` a change puts over the cap: not over it `before`,
/// or with more rules than before. A site over it already whose count stays
/// or shrinks (a rule removed) is never the change's doing. Pure.
fn newly_over(before: &BTreeMap<String, (Option<usize>, String)>, after: &BTreeMap<String, (Option<usize>, String)>) -> Vec<String> {
    after
        .iter()
        .filter(|(id, (n, _))| match before.get(*id) {
            None => true,
            Some((b, _)) => matches!((b, n), (Some(b), Some(n)) if n > b),
        })
        .map(|(_, (_, msg))| msg.clone())
        .collect()
}

/// The hosted sites MiraServe's check would leave out with `state` (a dry
/// run of the whole configuration with the certificate copies MiraServe
/// reads, as an apply's). For comparing two states: by site.
async fn rejected_with(rt: &'static Runtime, state: &State) -> Result<Vec<amira_miraserve::apply::SiteFailure>, AppError> {
    let (mut server, mut sites, panel) = build(rt, state, &trusted());
    let _ = install_certs(rt, &mut server, &mut sites).await;
    settle_carried(&mut sites);
    // A suspended site is checked in its unsuspended form: its rules come
    // back with it.
    for m in &mut sites {
        m.suspended = false;
    }
    let applier = applier(rt, &server);
    tokio::task::spawn_blocking(move || applier.dry_run(&server, &sites, &panel))
        .await
        .map_err(|e| AppError::Internal(format!("web server check task failed: {e}")))?
        .map_err(apply_error)
}

/// The AI Security Guard's denied paths of `domain` as recorded.
pub async fn guard_paths_of(domain: &str) -> Result<Vec<String>, AppError> {
    let rt = rt()?;
    let p = load_panel(rt).await.map_err(|e| AppError::Internal(format!("the web server's panel record cannot be read: {e}")))?;
    Ok(p.guard_paths.get(&domain.to_lowercase()).cloned().unwrap_or_default())
}

/// The AI Security Guard's denied paths of `domain` (empty: none). Saved;
/// the caller reloads. `Ok(false)`: nothing changed.
pub async fn set_guard_paths(domain: &str, paths: &[String]) -> Result<bool, AppError> {
    let rt = rt()?;
    let domain = safe_name(domain)?;
    let _guard = config_lock().await?;
    Ok(write_guard_paths_locked(rt, &domain, paths).await?.is_some())
}

/// [`set_guard_paths`] for a caller that holds the configuration lock:
/// `Some(previous paths)` when the record changed.
async fn write_guard_paths_locked(rt: &'static Runtime, domain: &str, paths: &[String]) -> Result<Option<Vec<String>>, AppError> {
    let path = Path::new(&rt.cfg.state_dir).join("panel.json");
    let mut p = load_panel(rt).await.map_err(|e| AppError::Internal(format!("the web server's panel record cannot be read: {e}")))?;
    let mut want: Vec<String> = paths.iter().filter(|x| amira_guard::exposure::safe_url_path(x)).cloned().collect();
    want.sort();
    want.dedup();
    let before = p.guard_paths.get(domain).cloned().unwrap_or_default();
    if before == want {
        return Ok(None);
    }
    if want.len() > MAX_GUARD_PATHS {
        return Err(AppError::Validation(format!("{domain} already has {MAX_GUARD_PATHS} paths blocked by the AI Security Guard: remove the files from the public folder and undo older blocks first")));
    }
    if want.is_empty() {
        p.guard_paths.remove(domain);
    } else {
        p.guard_paths.insert(domain.to_owned(), want);
    }
    // Only paths added can overflow a site's rules: an Undo (paths taken
    // away) is never held up by another site's state.
    let adds = want_added(&before, p.guard_paths.get(domain).map(Vec::as_slice).unwrap_or_default());
    let current = load_state(rt).await;
    let mut state = current.clone();
    state.panel.guard_paths.clone_from(&p.guard_paths);
    // Only a site this block puts over the cap (never another site that is
    // over it already).
    let over = if adds { newly_over(&over_rule_cap(rt, &current), &over_rule_cap(rt, &state)) } else { Vec::new() };
    if !over.is_empty() {
        return Err(AppError::Validation(format!("the site could not be written with this block (MiraServe takes {} rewrite rules per site): {}", amira_miraserve::render::MAX_REWRITE_RULES, over.join("; "))));
    }
    write_json(&path, &p).await?;
    Ok(Some(before))
}

/// `after` holds a path `before` does not. Pure.
fn want_added(before: &[String], after: &[String]) -> bool {
    after.iter().any(|p| !before.contains(p))
}

/// The AI Security Guard's denied paths of `domain` become `paths` and
/// MiraServe runs them, under the maintenance lock's share and ONE hold of
/// the configuration lock: from reading the old paths through the reload
/// and, when MiraServe does not take them (refused, deferred, the site
/// left out), putting them back — no other writer activates or overwrites
/// them in between. `Ok(false)`: nothing changed.
pub async fn apply_guard_paths(domain: &str, paths: &[String]) -> Result<bool, AppError> {
    let rt = rt()?;
    let domain = safe_name(domain)?;
    let _maintenance = crate::services::maintenance::shared().await?;
    let _guard = config_lock().await?;
    let Some(old) = write_guard_paths_locked(rt, &domain, paths).await? else { return Ok(false) };
    let applied = match reload_locked(rt).await {
        Ok(o) if o.activated => ensure_served(&domain),
        Ok(_) => Err(AppError::SystemCommand("the web server's reload is deferred (an upgrade is running); try again when it is over".to_owned())),
        Err(e) => Err(e),
    };
    if let Err(e) = applied {
        tracing::error!(error = %e, domain, "MiraServe did not take the guard's deny rules, putting them back");
        match write_guard_paths_locked(rt, &domain, &old).await {
            Err(r) => tracing::error!(error = %r, domain, "could not put the guard's deny rules back"),
            Ok(_) => {
                if let Err(r) = reload_locked(rt).await {
                    tracing::error!(error = %r, domain, "MiraServe did not reload after the guard's deny rules were put back");
                }
            }
        }
        return Err(e);
    }
    Ok(true)
}

/// The owed-apply marker: address lists that the panel's database holds and
/// MiraServe does not enforce yet (an apply was refused or deferred). Kept
/// in the state folder so a restart still owes it; the minute task of
/// [`crate::services::web_guard`] tries again while it is there.
const LISTS_OWED: &str = ".amira-deny-dirty";
static OWED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// An apply of the address lists is owed (see [`LISTS_OWED`]).
#[must_use]
pub fn lists_owed() -> bool {
    OWED.load(std::sync::atomic::Ordering::SeqCst) || RUNTIME.get().is_some_and(|rt| Path::new(&rt.cfg.state_dir).join(LISTS_OWED).exists())
}

/// Generation of the owed marker: every [`mark_lists_owed`] counts one.
/// An apply clears the marker only when nobody marked it again after the
/// apply read its inputs ([`clear_lists_owed_if`]): an exempt-list input
/// changed meanwhile (without the change lock) stays owed.
// (Starts at 1: 0 is "never clear", also right after a restart.)
static OWED_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// The current generation of the owed marker (read before an apply loads
/// its inputs).
#[must_use]
pub fn owed_generation() -> u64 {
    OWED_GEN.load(std::sync::atomic::Ordering::SeqCst)
}

/// Mark an apply of the address lists owed; returns the new generation.
/// Best effort on disk: a marker that cannot be written is still held in
/// memory for this process.
pub async fn mark_lists_owed() -> u64 {
    let _one = OWED_LOCK.lock().await;
    let g = OWED_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    OWED.store(true, std::sync::atomic::Ordering::SeqCst);
    write_owed_marker(true).await;
    g
}

/// Clear the owed marker when its generation is still `seen` (the apply
/// that activated read every input marked up to then). A mark that comes
/// in while it is cleared puts it back.
/// [`clear_lists_owed_if`] for an apply that is not [`set_guard`] (the
/// `access` lines of an older MiraServe).
pub async fn clear_owed(seen: u64) {
    clear_lists_owed_if(seen).await;
}

async fn clear_lists_owed_if(seen: u64) {
    // One mark or clear at a time: a mark never lands between the check
    // and the removal of the marker file.
    let _one = OWED_LOCK.lock().await;
    if seen == 0 || owed_generation() != seen {
        return;
    }
    OWED.store(false, std::sync::atomic::Ordering::SeqCst);
    write_owed_marker(false).await;
}

/// Serializes [`mark_lists_owed`] and [`clear_lists_owed_if`].
static OWED_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn write_owed_marker(owed: bool) {
    let Some(rt) = RUNTIME.get() else { return };
    let marker = Path::new(&rt.cfg.state_dir).join(LISTS_OWED);
    let r = if owed { tokio::fs::write(&marker, b"owed\n").await } else { tokio::fs::remove_file(&marker).await.or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) }) };
    if let Err(e) = r {
        tracing::warn!(marker = %marker.display(), error = %e, "MiraServe address lists: the owed-apply marker could not be changed");
    }
}

/// Have the root helper write one list file; returns its name, which must
/// be the one the panel computed from the same bytes.
async fn write_list_file(rt: &Runtime, file: &crate::services::ip_filters::ListFile) -> Result<(), AppError> {
    use tokio::io::AsyncWriteExt as _;
    let mut child = tokio::process::Command::new("sudo")
        .args(["-n", &rt.cfg.cert_helper, "list-write"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("the address-list helper could not be started: {e}")))?;
    let mut stdin = child.stdin.take().ok_or_else(|| AppError::Internal("no stdin for the address-list helper".to_owned()))?;
    let input = format!("kind {}\n{}", file.kind, file.text);
    let writer = tokio::spawn(async move {
        let r = stdin.write_all(input.as_bytes()).await;
        drop(stdin);
        r
    });
    let out = child.wait_with_output().await.map_err(|e| AppError::SystemCommand(format!("the address-list helper failed: {e}")))?;
    let _ = writer.await;
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr).trim().chars().take(300).collect::<String>();
        return Err(AppError::SystemCommand(format!("the address list '{}' could not be written: {why}", file.kind)));
    }
    let printed = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if printed != file.file_name() {
        return Err(AppError::SystemCommand(format!("the address-list helper wrote '{printed}', the panel expected '{}'", file.file_name())));
    }
    Ok(())
}

/// Remove list files no file in MiraServe's configuration folder names
/// (the root helper decides from that folder). Best effort.
async fn prune_lists(rt: &Runtime) {
    match tokio::process::Command::new("sudo").args(["-n", &rt.cfg.cert_helper, "list-prune"]).stdin(std::process::Stdio::null()).output().await {
        Ok(o) if o.status.success() => {
            let gone = String::from_utf8_lossy(&o.stdout);
            let n = gone.lines().filter(|l| !l.is_empty()).count();
            if n > 0 {
                tracing::debug!(removed = n, "MiraServe address lists: old files removed");
            }
        }
        Ok(o) => tracing::warn!(error = %String::from_utf8_lossy(&o.stderr).trim(), "MiraServe address lists: old files not removed"),
        Err(e) => tracing::warn!(error = %e, "MiraServe address lists: the helper did not run"),
    }
}

/// Put the address lists and refusal rules into service: the root helper
/// writes `files` (content-named, never changed), the record names them
/// ([`PanelState::guard`]) and MiraServe reloads — all under one hold of
/// the configuration lock, so no other writer activates a record that is
/// put back. When MiraServe refuses (or the reload is deferred), the
/// record is put back — MiraServe keeps enforcing the previous lists — the
/// apply stays owed and the error says why. Old files go once MiraServe
/// runs the new configuration. `seen`: the owed generation read before the
/// caller loaded its inputs ([`owed_generation`]).
pub async fn set_guard(files: &[crate::services::ip_filters::ListFile], refs: crate::services::ip_filters::GuardRefs, seen: u64) -> Result<(), AppError> {
    let rt = rt()?;
    if !lists_in_use() {
        return Err(not_yet("IP block list and Bot Protection rules"));
    }
    let path = Path::new(&rt.cfg.state_dir).join("panel.json");
    // The list files first, outside the configuration lock (other web
    // edits do not wait for them): content-named, never changed, and a new
    // one is kept by the pruning for 15 minutes even before a configuration
    // names it.
    for f in files {
        // A refused write (the folder's caps: old lists not pruned yet,
        // because no apply has activated since) prunes what no
        // configuration names any more (the helper keeps those named and
        // the 15-minute grace) and tries once more.
        if let Err(e) = write_list_file(rt, f).await {
            tracing::warn!(error = %e, "MiraServe address lists: a list was not written; old lists are pruned and it is tried again");
            prune_lists(rt).await;
            write_list_file(rt, f).await?;
        }
    }
    let guard = config_lock().await?;
    let mut p = load_panel(rt).await.map_err(|e| AppError::Internal(format!("the web server's panel record cannot be read: {e}")))?;
    let previous = p.clone();
    if p.guard == refs && p.blocklist.is_empty() && !lists_owed() {
        return Ok(());
    }
    p.guard = refs;
    // The `access` lines of older releases are replaced by the lists.
    p.blocklist.clear();
    // A site whose rewrite block would overflow would be left out of
    // the configuration: refused instead (nothing is saved).
    let current = load_state(rt).await;
    let mut state = current.clone();
    state.panel.guard.clone_from(&p.guard);
    state.panel.blocklist.clear();
    // Only a site the change puts over the cap: a removal, or a change of
    // the lists alone, is never refused for a site over it already.
    let over = newly_over(&over_rule_cap(rt, &current), &over_rule_cap(rt, &state));
    if !over.is_empty() {
        return Err(AppError::Validation(format!(
            "with Bot Protection's rules these sites could not be written (MiraServe takes {} rewrite rules per site): {}. Remove rules (or the site's imported .htaccess rules) first",
            amira_miraserve::render::MAX_REWRITE_RULES,
            over.join("; ")
        )));
    }
    // A rule MiraServe refuses (a pattern its own regular expressions do
    // not take) must never leave a site out: checked before it is saved.
    if p.guard.rules_every != previous.guard.rules_every || p.guard.rules_site != previous.guard.rules_site {
        // By site: a site left out already is not the change's doing, even
        // when its reasons change (a count that shrinks).
        let before = rejected_with(rt, &current).await?;
        let after = rejected_with(rt, &state).await?;
        let new: Vec<String> = after.iter().filter(|r| !before.iter().any(|b| b.id == r.id)).map(ToString::to_string).collect();
        if !new.is_empty() {
            return Err(AppError::Validation(format!(
                "MiraServe refuses these Bot Protection rules (nothing was changed): {}",
                new.join("; ").chars().take(600).collect::<String>()
            )));
        }
    }
    // Owed from here until MiraServe runs it. Cleared at activation only
    // when nobody marked in between (`seen` was read before the inputs).
    let mine = mark_lists_owed().await;
    let clear_with = if mine == seen + 1 { mine } else { 0 };
    write_json(&path, &p).await?;
    let applied = reload_locked(rt).await;
    match applied {
        Ok(o) if o.activated => {
            clear_lists_owed_if(clear_with).await;
            // (Pruning reads the configuration under the helper's own lock.)
            drop(guard);
            prune_lists(rt).await;
            Ok(())
        }
        // The switch's own conversion stages the configuration (written and
        // checked; the switch starts MiraServe with it): its success. Still
        // owed, so the panel applies once more after the switch. Only that
        // process: anywhere else a change MiraServe does not run is not done.
        Ok(_) if write_only() => Ok(()),
        // Deferred (an upgrade or a switch is running): the record goes back
        // to what runs, so the deferred reload activates no change the
        // caller takes back; the apply stays owed.
        Ok(_) => {
            put_back_guard(rt, &path, &previous).await;
            Err(AppError::SystemCommand("the web server's reload is deferred (an upgrade or a web server switch is running): nothing was changed; the panel applies the address lists again once it is over".to_owned()))
        }
        Err(e) => {
            // What MiraServe runs is the previous configuration: the record
            // says so again, and the apply stays owed.
            put_back_guard(rt, &path, &previous).await;
            tracing::error!(error = %e, "MiraServe did not take the address lists; the previous ones stay in force");
            // The error keeps its kind: a reload that failed (an operational
            // error, owed) is not a refusal of the lists themselves.
            Err(match e {
                AppError::Validation(m) => AppError::Validation(format!("MiraServe did not take the address lists; the previous ones stay in force: {m}")),
                other => other,
            })
        }
    }
}

/// The switch to a MiraServe that does not use address lists (an older
/// binary, or the kill switch): the address lists and refusal rules an
/// earlier MiraServe period stored are cleared (their loss was listed
/// before the switch), and the `access` lines too when `blocklist_too`
/// (this binary has none, or the kill switch is off). Saved only; the
/// conversion writes the configuration.
pub async fn clear_guard(blocklist_too: bool) -> Result<(), AppError> {
    let rt = rt()?;
    let _guard = config_lock().await?;
    let path = Path::new(&rt.cfg.state_dir).join("panel.json");
    let mut p = load_panel(rt).await.map_err(|e| AppError::Internal(format!("the web server's panel record cannot be read: {e}")))?;
    if p.guard.is_empty() && (!blocklist_too || p.blocklist.is_empty()) {
        return Ok(());
    }
    p.guard = crate::services::ip_filters::GuardRefs::default();
    if blocklist_too {
        p.blocklist.clear();
    }
    write_json(&path, &p).await
}

/// The address lists and refusal rules MiraServe must NOT enforce (the kill
/// switch, or a MiraServe without lists): the record drops them (and the
/// `access` lines too when `blocklist_too`) and MiraServe reloads until a
/// configuration without them runs. `reload_anyway`: reload even when the
/// record is already clear (an earlier attempt cleared it but MiraServe did
/// not take the configuration). `Err`: MiraServe still runs the previous
/// configuration (the caller keeps the apply owed).
pub async fn retire_guard(blocklist_too: bool, reload_anyway: bool) -> Result<(), AppError> {
    let rt = rt()?;
    // Never from defaults that stand in for an unanswered probe.
    refuse_unknown_features()?;
    let _guard = config_lock().await?;
    let path = Path::new(&rt.cfg.state_dir).join("panel.json");
    let mut p = load_panel(rt).await.map_err(|e| AppError::Internal(format!("the web server's panel record cannot be read: {e}")))?;
    let changed = !p.guard.is_empty() || (blocklist_too && !p.blocklist.is_empty());
    if changed {
        p.guard = crate::services::ip_filters::GuardRefs::default();
        if blocklist_too {
            p.blocklist.clear();
        }
        write_json(&path, &p).await?;
    }
    if !changed && !reload_anyway {
        return Ok(());
    }
    match reload_locked(rt).await {
        Ok(o) if o.activated => Ok(()),
        Ok(_) if write_only() => Ok(()),
        Ok(_) => Err(AppError::SystemCommand("the web server's reload is deferred (an upgrade is running): the panel applies it again once it is over".to_owned())),
        Err(e) => Err(e),
    }
}

/// [`set_guard`]'s compensation (the caller holds the configuration lock):
/// the record names the lists MiraServe runs again.
async fn put_back_guard(rt: &Runtime, path: &Path, previous: &PanelState) {
    match load_panel(rt).await {
        Ok(mut now) => {
            now.guard = previous.guard.clone();
            now.blocklist.clone_from(&previous.blocklist);
            if let Err(we) = write_json(path, &now).await {
                tracing::error!(error = %we, "MiraServe address lists: the previous record could not be put back");
            }
        }
        Err(e) => tracing::error!(error = %e, "MiraServe address lists: the record could not be read to put the previous one back"),
    }
}

/// IP Database on MiraServe (experimental): the merged blocklist for every
/// hosted site. MiraServe takes at most 256 lines per site — a longer list
/// is refused (a feed of thousands needs Nginx's `geo`).
pub async fn set_blocklist(cidrs: Vec<String>) -> Result<(), AppError> {
    if !cidrs.is_empty() && !uses().access {
        return Err(not_yet("IP block list"));
    }
    let longest_own = {
        let rt = rt()?;
        load_state(rt).await.sites.iter().map(|s| s.access.get("").map_or(0, Vec::len)).max().unwrap_or(0)
    };
    let room = amira_miraserve::model::MAX_ACCESS_RULES.saturating_sub(longest_own);
    if cidrs.len() > room {
        return Err(AppError::Validation(format!(
            "The active blocklists hold {} addresses; MiraServe takes {room} per site (256 lines, less the site's own list). Switch off a list or use fewer entries — a large feed needs Nginx.",
            cidrs.len()
        )));
    }
    let rt = rt()?;
    let _guard = config_lock().await?;
    let path = Path::new(&rt.cfg.state_dir).join("panel.json");
    let mut p = load_panel(rt).await.map_err(|e| AppError::Internal(format!("the web server's panel record cannot be read: {e}")))?;
    if p.blocklist == cidrs {
        return Ok(());
    }
    p.blocklist = cidrs;
    write_json(&path, &p).await
}

/// The sandbox's read-only trees: the configured ones. NEVER the users-file
/// folder /etc/miraserve/auth: MiraServe grants a site's basic-auth users
/// file itself, and refuses that folder as a read-tree (E202). A configured
/// list that names it (an older solo.toml) loses it here.
///
/// Plus systemd-resolved's folder when `/etc/resolv.conf` links into it
/// ([`Runtime::resolver_tree`]): resolved replaces its file there (a lease
/// renewal), and MiraServe can read the new one only through a grant on the
/// folder. Never when a socket tree (or a configured tree) already overlaps
/// it: the trees stay disjoint. A change of this list changes the restart
/// fingerprint, so the first apply with it restarts MiraServe once (a reload
/// does not add a grant).
fn read_trees(rt: &Runtime) -> Vec<String> {
    let auth = crate::services::directory_privacy::MIRASERVE_AUTH_ROOT;
    let mut trees: Vec<String> = rt.cfg.read_trees.iter().filter(|t| t.trim_end_matches('/') != auth).cloned().collect();
    if let Some(resolved) = rt.resolver_tree.as_deref() {
        let overlaps = |t: &String| {
            let t = t.trim_end_matches('/');
            t == resolved || resolved.starts_with(&format!("{t}/")) || t.starts_with(&format!("{resolved}/"))
        };
        if !trees.iter().chain(&rt.cfg.socket_trees).any(overlaps) {
            trees.push(resolved.to_owned());
        }
    }
    trees
}

/// The 422 of a password or a visitor list for ONE folder on MiraServe.
pub const PER_FOLDER: &str = "per-folder protection is not available on MiraServe yet — protect the whole site or keep this site on Nginx";

/// A password-protected folder of a site (Directory Privacy; experimental):
/// `Some((users file, realm))` protects `folder` (`/` or `members/sub`),
/// `None` lifts it. MiraServe checks the site block (with `--fs`: the users
/// file is read — bcrypt only, outside every served root) before the record
/// is saved.
pub async fn set_protected(domain: &str, folder: &str, protection: Option<(String, String)>) -> Result<(), AppError> {
    if protection.is_some() && !uses().basic_auth {
        return Err(not_yet("Password-protected folders"));
    }
    let rt = rt()?;
    let domain = safe_name(domain)?;
    let folder = folder.trim_matches('/').to_owned();
    if protection.is_some() && !folder.is_empty() {
        return Err(AppError::Validation(PER_FOLDER.to_owned()));
    }
    let _guard = config_lock().await?;
    let Some(mut site) = load_site(rt, &domain).await? else {
        return if protection.is_none() { Ok(()) } else { Err(AppError::NotFoundMsg(format!("{domain} has no web server record yet"))) };
    };
    site.protected.retain(|p| p.folder.trim_matches('/') != folder);
    if let Some((users_file, realm)) = protection {
        site.protected.push(StoredProtected { folder: if folder.is_empty() { "/".to_owned() } else { folder }, users_file, realm });
        site.protected.sort_by(|a, b| a.folder.cmp(&b.folder));
        precheck(rt, &site).await?;
    }
    save_site(rt, &site).await
}

/// A `.htaccess` import with more than rewrite rules: the rules,
/// the site's header changes and the visitor lists, saved together after
/// MiraServe checked the site block with all of them.
pub async fn set_imported(
    domain: &str,
    rules: Vec<amira_miraserve::RewriteRule>,
    headers: Vec<amira_miraserve::HeaderChange>,
    access: BTreeMap<String, Vec<amira_miraserve::AccessRule>>,
) -> Result<(), AppError> {
    let u = uses();
    if !headers.is_empty() && !u.headers {
        return Err(not_yet("Response headers per site"));
    }
    if !access.is_empty() && !u.access {
        return Err(not_yet("Visitor address lists"));
    }
    if access.keys().any(|k| !k.trim_matches('/').is_empty()) {
        return Err(AppError::Validation(PER_FOLDER.to_owned()));
    }
    let rt = rt()?;
    let domain = safe_name(domain)?;
    let _guard = config_lock().await?;
    let Some(mut site) = load_site(rt, &domain).await? else {
        return Err(AppError::NotFoundMsg(format!("{domain} has no web server record yet")));
    };
    if !rules.is_empty() && matches!(site.kind, StoredKind::Proxy { .. }) {
        return Err(AppError::Validation("This domain serves an app through a proxy: .htaccess rules are about files and are not applied".to_owned()));
    }
    site.rewrites = rules;
    site.headers = headers;
    // The site's own list is stored under "": "/" (accepted above) means
    // the same and is stored as "".
    let mut root: Vec<amira_miraserve::AccessRule> = Vec::new();
    for (_, list) in access {
        root.extend(list);
    }
    site.access = if root.is_empty() { BTreeMap::new() } else { BTreeMap::from([(String::new(), root)]) };
    precheck(rt, &site).await?;
    save_site(rt, &site).await
}

/// What an import set on a site (rules, header changes, visitor lists),
/// to put back when the apply after it fails.
#[derive(Debug, Clone)]
pub struct ImportedCopy {
    rules: Vec<amira_miraserve::RewriteRule>,
    headers: Vec<amira_miraserve::HeaderChange>,
    access: BTreeMap<String, Vec<amira_miraserve::AccessRule>>,
}

pub async fn imported_copy(domain: &str) -> Option<ImportedCopy> {
    let rt = rt().ok()?;
    let domain = safe_name(domain).ok()?;
    let _guard = config_lock().await.ok()?;
    let site = peek_site(rt, &domain).await?;
    Some(ImportedCopy { rules: site.rewrites, headers: site.headers, access: site.access })
}

/// Put an [`ImportedCopy`] back as it was (no feature checks: it was
/// accepted before).
pub async fn restore_imported(domain: &str, copy: ImportedCopy) -> Result<(), AppError> {
    let rt = rt()?;
    let domain = safe_name(domain)?;
    let _guard = config_lock().await?;
    let Some(mut site) = load_site(rt, &domain).await? else {
        return Ok(());
    };
    site.rewrites = copy.rules;
    site.headers = copy.headers;
    site.access = copy.access;
    save_site(rt, &site).await
}

impl ImportedCopy {
    #[must_use]
    pub fn rules(&self) -> &[amira_miraserve::RewriteRule] {
        &self.rules
    }
    #[must_use]
    pub fn extras(&self) -> crate::services::webserver::ImportExtras {
        crate::services::webserver::ImportExtras { headers: self.headers.clone(), access: self.access.clone() }
    }
}

/// Hotlink protection of a site (`None`: off). MiraServe checks the site
/// block with the rule before the record is saved.
pub async fn set_hotlink(domain: &str, hotlink: Option<StoredHotlink>) -> Result<(), AppError> {
    let rt = rt()?;
    let domain = safe_name(domain)?;
    let _guard = config_lock().await?;
    let Some(mut site) = load_site(rt, &domain).await? else {
        return if hotlink.is_none() { Ok(()) } else { Err(AppError::NotFoundMsg(format!("{domain} has no web server record yet"))) };
    };
    if site.hotlink == hotlink {
        return Ok(());
    }
    if let Some(h) = &hotlink {
        // The same names the site is rendered with.
        hotlink_rule(&[domain.clone(), format!("www.{domain}")], h)?;
    }
    site.hotlink = hotlink;
    if site.hotlink.is_some() {
        precheck(rt, &site).await?;
    }
    save_site(rt, &site).await
}

/// The URL path of an open session, or `None`.
pub async fn terminal_path(port: u16) -> Option<String> {
    let rt = rt().ok()?;
    read_json::<StoredTool>(&dir(rt, "terminal").join(format!("{port}.json"))).await.and_then(|t| t.path())
}

pub async fn remove_terminals(ports: &[u16]) -> Result<(), AppError> {
    let rt = rt()?;
    let _guard = config_lock().await?;
    for port in ports {
        let _ = tokio::fs::remove_file(dir(rt, "terminal").join(format!("{port}.json"))).await;
    }
    Ok(())
}

async fn update_panel(change: impl FnOnce(&mut PanelState)) -> Result<(), AppError> {
    let rt = rt()?;
    let _guard = config_lock().await?;
    let mut panel = load_panel(rt).await.map_err(|e| AppError::Internal(format!("the web server's panel record cannot be read: {e}")))?;
    change(&mut panel);
    write_json(&Path::new(&rt.cfg.state_dir).join("panel.json"), &panel).await
}

/// The panel got a hostname and a certificate (setup wizard, Settings).
/// Webmail answers on `webmail_host` with the same certificate.
pub async fn set_panel(hostname: &str, cert: &str, key: &str, webmail_host: Option<&str>) -> Result<(), AppError> {
    let hostname = safe_name(hostname)?;
    let webmail_host = webmail_host.map(safe_name).transpose()?;
    let placeholder = rt()?.cfg.default_cert.clone();
    update_panel(|p| {
        // "Name the panel without a certificate" passes the placeholder:
        // it must not replace a real certificate the same hostname has.
        let keep = cert == placeholder && p.hostname.as_deref() == Some(hostname.as_str()) && p.cert.is_some();
        if !keep {
            p.cert = Some(cert.to_owned());
            p.key = Some(key.to_owned());
        }
        p.acme_hosts.retain(|h| *h != hostname && Some(h) != webmail_host.as_ref());
        p.hostname = Some(hostname);
        p.webmail_host = webmail_host;
    })
    .await
}

/// Names that must answer the ACME challenge now (empty: none any more).
pub async fn set_acme_hosts(hosts: &[String]) -> Result<(), AppError> {
    let hosts: Vec<String> = hosts.iter().map(|h| safe_name(h)).collect::<Result<_, _>>()?;
    update_panel(|p| p.acme_hosts = hosts).await
}

/// Every name of a certificate order must be a hostname MiraServe serves, or
/// the challenge request gets 421: the site blocks name the domain and its
/// `www`, but an order can also carry `mail.<domain>` (services::ssl) or a
/// name with no site yet. Names no site owns get the challenge-only block.
/// Returns whether a name was added (the caller then reloads).
pub async fn add_acme_hosts(hosts: &[String]) -> Result<bool, AppError> {
    let hosts: Vec<String> = hosts.iter().filter(|h| !h.starts_with("*.")).map(|h| safe_name(h)).collect::<Result<_, _>>()?;
    let mut added = false;
    update_panel(|p| {
        for h in hosts {
            if !p.acme_hosts.contains(&h) {
                p.acme_hosts.push(h);
                added = true;
            }
        }
    })
    .await?;
    Ok(added)
}

/// The order is over: the names leave the challenge-only block at the next apply.
pub async fn remove_acme_hosts(hosts: &[String]) -> Result<(), AppError> {
    let hosts: Vec<String> = hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
    update_panel(|p| p.acme_hosts.retain(|h| !hosts.contains(h))).await
}

/// `nginx::test_nginx_config`: would MiraServe take the records as they are?
pub async fn test() -> Result<(), AppError> {
    let rt = rt()?;
    let _guard = config_lock().await?;
    run_apply(rt, false, true).await.map(|_| ())
}

/// `nginx::reload_nginx`: write the file from the records and reload (the
/// reload also re-reads certificate files).
/// A configuration was written while a switch held its lock and not yet
/// activated, or an apply was stopped by a failed probe ([`run_apply`]).
static PENDING_ACTIVATION: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// What the running MiraServe configuration means for the panel's loopback
/// probes ([`ip_filters::loopback_probe_header`]): noted at every
/// activation, read from the file until the first one.
static LIVE_PROBE_NEEDS: std::sync::Mutex<Option<crate::services::ip_filters::ProbeNeeds>> = std::sync::Mutex::new(None);

/// The configuration at `path` is what MiraServe runs now (at start, after
/// an activation, after a roll back). A file that cannot be read is not
/// noted: what was known stays, and it is read again when asked.
fn note_live_config(path: &str) {
    match std::fs::read_to_string(path) {
        Ok(text) => *LIVE_PROBE_NEEDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(crate::services::ip_filters::probe_needs(&text)),
        Err(e) => tracing::warn!(path, error = %e, "MiraServe's configuration could not be read (asked again when needed)"),
    }
}

/// [`crate::services::ip_filters::ProbeNeeds`] of what MiraServe runs: the
/// configuration last activated, else the file it started with. Without a
/// runtime: none.
#[must_use]
pub fn live_probe_needs() -> crate::services::ip_filters::ProbeNeeds {
    let Some(rt) = RUNTIME.get() else { return crate::services::ip_filters::ProbeNeeds::default() };
    if let Some(n) = *LIVE_PROBE_NEEDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner) {
        return n;
    }
    // (Noted at `init` before any task; read again only when that read
    // failed.)
    note_live_config(&rt.cfg.config_path);
    LIVE_PROBE_NEEDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).unwrap_or_default()
}

/// After a switch between the web servers, or once MiraServe answers a
/// probe that had failed: activate the configuration the panel wrote while
/// the switch held its lock (or the apply the failed probe stopped) — a restart when a listener
/// or the sandbox differs from what MiraServe started with. `Ok(false)`:
/// nothing was pending.
pub async fn activate_pending() -> Result<bool, AppError> {
    // A failed probe is asked again here (every minute), whether or not
    // anything waits.
    if let Some(rt) = RUNTIME.get() {
        if probe_failed() && !PROBING.load(std::sync::atomic::Ordering::Acquire) {
            let binary = PathBuf::from(&rt.cfg.binary);
            let _ = tokio::task::spawn_blocking(move || run_probe(&binary)).await;
        }
    }
    if !PENDING_ACTIVATION.load(std::sync::atomic::Ordering::SeqCst) || crate::services::webserver::switch_in_progress() {
        return Ok(false);
    }
    reload().await.map(|()| true)
}

/// At most one scheduled reload running and one queued (requests do not
/// each queue a reload of their own behind the configuration lock). Pure,
/// for the tests.
#[derive(Debug, Default)]
pub struct Coalescer {
    running: bool,
    queued: bool,
}

impl Coalescer {
    /// A reload is asked for: true when the caller must start the worker
    /// (none runs); a request while one is queued is absorbed by it.
    pub fn request(&mut self) -> bool {
        if self.queued {
            return false;
        }
        self.queued = true;
        if self.running {
            return false;
        }
        self.running = true;
        true
    }
    /// The worker takes the queued request (before it reloads).
    pub fn begin(&mut self) {
        self.queued = false;
    }
    /// The worker's reload is done: true when another was asked for
    /// meanwhile (it reloads once more), false when it stops.
    pub fn finish(&mut self) -> bool {
        if self.queued {
            return true;
        }
        self.running = false;
        false
    }
}

static SCHEDULED: std::sync::Mutex<Coalescer> = std::sync::Mutex::new(Coalescer { running: false, queued: false });

/// Wait while an upgrade may still roll back (its fence): the configuration
/// it would roll back to must not change underneath it.
async fn wait_for_upgrade_commit() {
    let mut said = false;
    while crate::services::webserver::upgrade_in_progress() {
        if !said {
            tracing::info!("MiraServe apply deferred until the running upgrade has committed");
            said = true;
        }
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    }
}

/// A reload soon, in the background, coalesced: after a PHP-FPM pool was
/// written (its size is in each PHP route: max-streamed-answers) or a site's
/// PHP settings changed (max_execution_time: the route's timeout). Spawned,
/// never awaited by the caller — a pool write inside an apply must not wait
/// for the configuration lock it holds.
pub fn schedule_reload() {
    if RUNTIME.get().is_none() || write_only() || !crate::services::webserver::is_miraserve() {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else { return };
    let start = SCHEDULED.lock().map(|mut c| c.request()).unwrap_or(false);
    if !start {
        return;
    }
    handle.spawn(async {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            wait_for_upgrade_commit().await;
            if let Ok(mut c) = SCHEDULED.lock() {
                c.begin();
            }
            if let Err(e) = reload().await {
                tracing::warn!(error = %e, "MiraServe not reloaded after a PHP-FPM pool or PHP settings change (applies at the next apply)");
            }
            let again = SCHEDULED.lock().map(|mut c| c.finish()).unwrap_or(false);
            if !again {
                break;
            }
        }
    });
}

/// The applies while an upgrade may still roll back (its fence is up).
/// Pure state, for the tests; the production gate is [`GATE`].
///
/// - The panel's FIRST successful apply (the new version's startup
///   activation, which the upgrade's verify waits for) runs during the
///   fence. A failed one leaves the flag unset: the next caller tries again
///   (a transient failure must not make every later apply wait for the
///   commit while the upgrade's verify waits for an apply).
/// - After it, an apply under the fence is deferred to ONE waiter, which
///   applies once the fence clears and stays pending until an apply
///   succeeds (retried with backoff).
/// - The decision is taken under the configuration lock (two callers at
///   start cannot both pass as "the first").
#[derive(Debug, Default)]
pub struct ApplyGate {
    startup_applied: std::sync::atomic::AtomicBool,
    deferred: std::sync::atomic::AtomicBool,
}

/// What [`ApplyGate::decide`] says (taken under the configuration lock).
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Apply now.
    Apply,
    /// Deferred; `start_waiter`: no waiter runs yet, the caller starts one.
    Defer { start_waiter: bool },
}

impl ApplyGate {
    pub const fn new() -> Self {
        Self { startup_applied: std::sync::atomic::AtomicBool::new(false), deferred: std::sync::atomic::AtomicBool::new(false) }
    }

    /// Decide for one apply (call it holding the configuration lock).
    pub fn decide(&self, fenced: bool) -> Decision {
        use std::sync::atomic::Ordering::SeqCst;
        if fenced && self.startup_applied.load(SeqCst) {
            return Decision::Defer { start_waiter: !self.deferred.swap(true, SeqCst) };
        }
        Decision::Apply
    }

    /// The outcome of an apply that ran: only a success counts as the
    /// startup activation.
    pub fn applied(&self, ok: bool) {
        if ok {
            self.startup_applied.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// The waiter's apply succeeded: nothing is pending any more.
    pub fn deferred_done(&self) {
        self.deferred.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    #[must_use]
    pub fn deferred_pending(&self) -> bool {
        self.deferred.load(std::sync::atomic::Ordering::SeqCst)
    }
}

static GATE: ApplyGate = ApplyGate::new();

/// The deferred waiter: wait while `fenced()`, then apply until it
/// succeeds, sleeping between failures (10 s doubling to 300 s). Generic,
/// for the tests.
async fn run_deferred<F, Fut, S, SFut>(gate: &ApplyGate, fenced: impl Fn() -> bool, mut apply: F, sleep: S)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), AppError>>,
    S: Fn(std::time::Duration) -> SFut,
    SFut: std::future::Future<Output = ()>,
{
    let mut backoff = std::time::Duration::from_secs(10);
    loop {
        while fenced() {
            sleep(std::time::Duration::from_secs(10)).await;
        }
        match apply().await {
            Ok(()) => {
                gate.deferred_done();
                return;
            }
            Err(e) => {
                tracing::warn!(error = %e, retry_secs = backoff.as_secs(), "MiraServe: the apply deferred during the upgrade failed; tried again");
                sleep(backoff).await;
                backoff = (backoff * 2).min(std::time::Duration::from_secs(300));
            }
        }
    }
}

pub async fn reload() -> Result<(), AppError> {
    reload_with_outcome().await.map(|_| ())
}

/// [`reload`], returning what this reload did ([`ApplyOutcome`]): a
/// deferred reload (upgrade in progress) did not activate anything.
pub async fn reload_with_outcome() -> Result<ApplyOutcome, AppError> {
    let rt = rt()?;
    // Under the configuration lock: the decision and the apply.
    let _guard = config_lock().await?;
    reload_locked(rt).await
}

/// [`reload_with_outcome`] for a caller that holds the configuration lock.
async fn reload_locked(rt: &'static Runtime) -> Result<ApplyOutcome, AppError> {
    match GATE.decide(crate::services::webserver::upgrade_in_progress()) {
        Decision::Defer { start_waiter } => {
            if start_waiter {
                match tokio::runtime::Handle::try_current() {
                    Ok(handle) => {
                        handle.spawn(run_deferred(
                            &GATE,
                            crate::services::webserver::upgrade_in_progress,
                            reload_unfenced,
                            tokio::time::sleep,
                        ));
                    }
                    Err(_) => GATE.deferred_done(),
                }
            }
            Ok(ApplyOutcome::default())
        }
        Decision::Apply => {
            refresh_error_pages(rt).await;
            let result = run_apply(rt, true, false).await;
            GATE.applied(result.is_ok());
            result
        }
    }
}

/// The waiter's apply (the fence has cleared): write the file from the
/// records and reload.
async fn reload_unfenced() -> Result<(), AppError> {
    let rt = rt()?;
    let _guard = config_lock().await?;
    refresh_error_pages(rt).await;
    let result = run_apply(rt, true, false).await;
    GATE.applied(result.is_ok());
    result.map(|_| ())
}

/// Write the configuration file from the records without reloading or
/// starting MiraServe (`amira-solo webserver convert miraserve`: Nginx still
/// holds the ports; the switch script starts MiraServe afterwards). Returns
/// the sites MiraServe refused.
pub async fn write_config() -> Result<Vec<String>, AppError> {
    let rt = rt()?;
    let _guard = config_lock().await?;
    refresh_error_pages(rt).await;
    let mut state = load_state(rt).await;
    refuse_unreadable(&state)?;
    refuse_unknown_features()?;
    refuse_unrepresentable(&state)?;
    refuse_unsafe_owner_dir(rt)?;
    let _ = usable_error_pages(rt, &mut state);
    let (mut server, mut sites, panel) = build(rt, &state, &trusted());
    // A site whose certificate cannot be carried would answer with the
    // placeholder after the switch while it had its own before: the
    // conversion fails and the switch rolls back.
    let (_, lost, _) = install_certs(rt, &mut server, &mut sites).await;
    settle_carried(&mut sites);
    if !lost.is_empty() {
        return Err(AppError::SystemCommand(format!(
            "certificate(s) could not be given to MiraServe, so those sites would answer with another certificate: {}",
            lost.join("; ")
        )));
    }
    let applier = applier(rt, &server);
    let outcome = tokio::task::spawn_blocking(move || applier.write(&server, &sites, &panel))
        .await
        .map_err(|e| AppError::Internal(format!("web server write task failed: {e}")))?
        .map_err(apply_error)?;
    Ok(outcome.rejected.iter().map(ToString::to_string).collect())
}

/// `nginx::get_version`.
pub async fn version() -> Result<String, AppError> {
    let rt = rt()?;
    let out = tokio::process::Command::new(&rt.cfg.binary).arg("version").output().await.map_err(|e| AppError::SystemCommand(format!("miraserve version: {e}")))?;
    Ok(String::from_utf8_lossy(&out.stdout).lines().next().unwrap_or("").trim().trim_start_matches("miraserve").trim().to_owned())
}

/// `nginx::is_running`.
pub async fn is_running() -> bool {
    let Ok(rt) = rt() else { return false };
    tokio::process::Command::new("systemctl").args(["is-active", "--quiet", &rt.cfg.unit]).status().await.is_ok_and(|s| s.success())
}

/// Every site record and load-balancer record (domain, name) — a folder that
/// cannot be read is an error. For the switch's reconciliation.
pub async fn record_inventory() -> Result<(Vec<String>, Vec<(String, Option<String>)>), AppError> {
    let rt = rt()?;
    let (sites, bad) = read_dir_json_checked::<StoredSite>(&dir(rt, "sites")).await;
    let (lbs, bad_lb) = read_dir_json_checked::<StoredLb>(&dir(rt, "lb")).await;
    if let Some(b) = bad.iter().chain(bad_lb.iter()).next() {
        return Err(AppError::Internal(format!("web server records cannot be read: {b}")));
    }
    Ok((sites.into_iter().map(|s| s.domain).collect(), lbs.into_iter().map(|l| (l.name, l.domain)).collect()))
}

/// Domains of the sites MiraServe serves (enabled records), sorted.
pub async fn enabled_sites() -> Vec<String> {
    let Ok(rt) = rt() else { return Vec::new() };
    let mut names: Vec<String> = read_dir_json::<StoredSite>(&dir(rt, "sites")).await.into_iter().filter(|s| s.enabled).map(|s| s.domain).collect();
    names.sort();
    names
}

/// True when the site has MiraServe's `wordpress-hardened` preset, which
/// blocks xmlrpc.php and PHP in the uploads folder.
pub async fn has_wordpress_preset(domain: &str) -> bool {
    let Ok(rt) = rt() else { return false };
    let Ok(domain) = safe_name(domain) else { return false };
    peek_site(rt, &domain).await.is_some_and(|s| s.wordpress)
}

/// The proxied port of every app site, for `services::workloads` (which read
/// `proxy_pass` lines out of `sites-available` on Nginx).
pub async fn proxy_ports() -> std::collections::HashMap<u16, String> {
    let Ok(rt) = rt() else { return std::collections::HashMap::new() };
    load_state(rt).await.sites.into_iter().filter_map(|s| match s.kind {
        StoredKind::Proxy { port } => Some((port, s.domain)),
        StoredKind::Php { .. } => None,
    }).collect()
}

#[cfg(test)]
mod copy_failure_tests {
    use super::*;

    #[test]
    fn a_failed_consumer_marks_its_source_for_the_whole_apply() {
        let panel = "/opt/amira-solo/ssl/certs/panel.example/fullchain.pem".to_owned();
        let site = "/opt/amira-solo/ssl/certs/site.example/fullchain.pem".to_owned();
        // Panel copy fails, webmail (same source) succeeds: still failed.
        let first = [(panel.clone(), false), (panel.clone(), true), (site.clone(), true)];
        assert_eq!(failed_sources(&first), vec![panel.clone()]);
        // Success first, failure second: the same.
        assert_eq!(failed_sources(&[(panel.clone(), true), (format!("{panel}/"), false)]), vec![panel.clone()]);
        // The next apply copies everything: nothing failed.
        assert!(failed_sources(&[(panel.clone(), true), (panel.clone(), true), (site.clone(), true)]).is_empty());
    }

    #[test]
    fn a_pair_is_loaded_only_by_an_activating_apply_that_copied_it() {
        let panel = "/opt/amira-solo/ssl/certs/panel.example/fullchain.pem";
        let site = "/opt/amira-solo/ssl/certs/site.example/fullchain.pem";
        let outcome = |activated, failed: &[&str]| ApplyOutcome {
            activated,
            copy_failed: failed_sources(&failed.iter().map(|f| ((*f).to_owned(), false)).collect::<Vec<_>>()).into_iter().collect(),
        };
        // Not activated (dry run, write-only, deferred, held by a switch).
        assert!(!outcome(false, &[]).loaded(site));
        assert!(!ApplyOutcome::default().loaded(site));
        // Its own copy failed (any spelling of the path).
        assert!(!outcome(true, &[site]).loaded(site));
        assert!(!outcome(true, &[site]).loaded("/opt/amira-solo/ssl/certs//site.example/fullchain.pem"));
        // Another source failed: this one is loaded.
        assert!(outcome(true, &[panel]).loaded(site));
        assert!(outcome(true, &[]).loaded(site));
        assert!(ApplyOutcome::activated().loaded(panel));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A session record is readable by the panel only.
    #[tokio::test]
    async fn a_session_record_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let folder = tmp.path().join("terminal");
        std::fs::create_dir(&folder).unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o750)).unwrap();
        let file = folder.join("10042.json");
        write_json(&file, &StoredTool { port: 10042, token: "Zm9vYmFyYmF6cXV4X2Zvby1iYXItYmF6".into(), kind: "terminal".into() }).await.unwrap();
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&folder).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1, "no temporary file stays");
    }

    #[tokio::test]
    async fn without_its_panel_record_no_panel_name_is_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let mut rt = rt();
        rt.cfg.state_dir = dir.path().display().to_string();
        rt.cfg.panel_hosts = vec!["srv1.example.org".into()];
        assert_eq!(served_panel_hosts_in(&rt).await, None, "missing panel.json");
        std::fs::write(dir.path().join("panel.json"), "{ not json").unwrap();
        assert_eq!(served_panel_hosts_in(&rt).await, None, "unreadable panel.json");
        std::fs::write(dir.path().join("panel.json"), "{}").unwrap();
        assert!(served_panel_hosts_in(&rt).await.unwrap().contains(&"srv1.example.org".to_owned()));
        std::fs::write(dir.path().join("panel.json"), r#"{"hostname":"panel.example.com"}"#).unwrap();
        let named = served_panel_hosts_in(&rt).await.unwrap();
        assert!(named.contains(&"panel.example.com".to_owned()) && !named.contains(&"srv1.example.org".to_owned()), "{named:?}");
    }

    #[test]
    fn the_panel_answers_under_the_installers_names_until_it_has_a_hostname() {
        let mut rt = rt();
        rt.cfg.panel_hosts = vec!["srv1.example.org".into(), "203.0.113.7".into(), "localhost".into()];
        assert_eq!(panel_hosts(&rt, &PanelState::default()), vec!["srv1.example.org", "203.0.113.7"]);
        let named = PanelState { hostname: Some("panel.example.com".into()), ..PanelState::default() };
        assert_eq!(panel_hosts(&rt, &named), vec!["panel.example.com", "203.0.113.7"]);
    }

    fn rt() -> Runtime {
        let mut cfg = MiraserveConfig::default();
        cfg.panel_port = Some(3080);
        cfg.panel_hosts = vec!["203.0.113.7".into()];
        Runtime { cfg, backend_port: 3090, home_base: "/home".into(), resolver_tree: None }
    }

    fn php(domain: &str) -> StoredSite {
        StoredSite {
            domain: domain.into(),
            kind: StoredKind::Php { username: "usr_a".into(), php_version: "8.3".into(), docroot: format!("/home/usr_a/public_html/{domain}") },
            cert: None,
            key: None,
            enabled: true,
            suspended: false,
            front_controllers: vec![],
            wordpress: false,
            spa: false,
            error_pages: BTreeMap::new(),
        error_page_sources: BTreeMap::new(), redirects: Vec::new(), host_redirect: None, regex_redirects: Vec::new(), rewrites: Vec::new(), hotlink: None,
        headers: Vec::new(), access: BTreeMap::new(), protected: Vec::new(), force_https: true,
        }
    }

    /// A switch back to Nginx reads the fallback from the record: on, off,
    /// no record, and a record that cannot be read (an error, not "off").
    #[tokio::test]
    async fn the_spa_flag_is_read_from_the_record() {
        let t = tempfile::tempdir().unwrap();
        let mut site = php("spa.test");
        site.spa = true;
        write_json(&t.path().join("sites/spa.test.json"), &site).await.unwrap();
        write_json(&t.path().join("sites/plain.test.json"), &php("plain.test")).await.unwrap();
        std::fs::write(t.path().join("sites/bad.test.json"), "{").unwrap();
        assert_eq!(recorded_spa_in(t.path(), "spa.test").await.unwrap(), Some(true));
        assert_eq!(recorded_spa_in(t.path(), "plain.test").await.unwrap(), Some(false));
        assert_eq!(recorded_spa_in(t.path(), "none.test").await.unwrap(), None);
        assert!(recorded_spa_in(t.path(), "bad.test").await.is_err());
    }

    /// What the installed MiraServe takes decides what is written.
    /// 349da3f (nothing), 564ece7 (headers, file tests), and the
    /// experimental access lists / passwords only with the panel's switch.
    #[test]
    fn error_pages_of_an_owner_dir_site_go_into_the_home_without_following_links() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home/usr_a");
        std::fs::create_dir_all(&home).unwrap();
        let home_s = home.to_string_lossy().into_owned();
        let pages = vec![(404u16, "404.html".to_owned(), b"<h1>gone</h1>".to_vec())];
        let copies = rt.block_on(write_home_pages("", &home_s, "a.example", &pages)).expect("written");
        let p = copies.get(&404).unwrap();
        assert_eq!(p, &format!("{home_s}/.amira/error-pages/a.example/404.html"));
        assert_eq!(std::fs::read(p).unwrap(), b"<h1>gone</h1>");
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(std::fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o644);
        // A page no longer configured goes; a link put in place of a folder is refused.
        rt.block_on(write_home_pages("", &home_s, "a.example", &[])).unwrap();
        assert!(!std::path::Path::new(p).exists());
        let other = t.path().join("elsewhere");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::remove_dir_all(home.join(".amira/error-pages")).unwrap();
        std::os::unix::fs::symlink(&other, home.join(".amira/error-pages")).unwrap();
        assert!(rt.block_on(write_home_pages("", &home_s, "a.example", &pages)).is_err());
        assert!(std::fs::read_dir(&other).unwrap().next().is_none(), "nothing written through the link");
    }

    #[test]
    fn stored_security_controls_are_never_dropped_silently() {
        use amira_miraserve::features::Features;
        let all = Features { headers: true, file_tests: true, access: true, basic_auth: true, owner_dir: true, reload_json: false, acme_webroot: false, streamed_answers: false, http_serve: false, deny_list: false };
        let mut state = State::default();
        let mut site = php("a.example");
        site.access.insert(String::new(), vec![amira_miraserve::AccessRule { allow: false, source: "192.0.2.7".into() }]);
        site.protected.push(StoredProtected { folder: "/".into(), users_file: "/etc/miraserve/auth/a.example.htpasswd".into(), realm: "R".into() });
        state.sites.push(site);
        assert!(unrepresentable(&state, all, true).is_empty());
        // A probe that failed (or a binary without them): both are named.
        let lost = unrepresentable(&state, Features::default(), true);
        assert!(lost.iter().any(|l| l.contains("visitor")) && lost.iter().any(|l| l.contains("password")), "{lost:?}");
        state.panel.blocklist = vec!["198.51.100.0/24".into()];
        assert!(unrepresentable(&state, Features { access: false, ..all }, true).iter().any(|l| l.contains("block list")));
        // A folder's protection can never be written: always named.
        state.sites[0].protected[0].folder = "members".into();
        assert!(unrepresentable(&state, all, true).iter().any(|l| l.contains("password")));
        // Stored address lists: a binary without them (or a failed probe)
        // is refused; the kill switch is not.
        let mut g = State::default();
        g.panel.guard.every_site.push(amira_miraserve::model::DenyList { path: "/etc/miraserve/lists/feeds-0123456789abcdef.list".into(), label: "feeds".into() });
        assert!(unrepresentable(&g, all, true).iter().any(|l| l.contains("address lists")));
        assert!(unrepresentable(&g, Features::default(), true).iter().any(|l| l.contains("address lists")));
        assert!(unrepresentable(&g, Features { deny_list: true, ..all }, true).is_empty());
        assert!(unrepresentable(&g, all, false).is_empty());
    }

    #[test]
    fn the_helper_gets_a_name_never_a_path() {
        let p = |c: &str, k: &str| TlsPair { cert: c.into(), key: k.into() };
        assert_eq!(helper_name(&p("/opt/amira-solo/ssl/panel.crt", "/opt/amira-solo/ssl/panel.key")).as_deref(), Some("_default"));
        assert_eq!(helper_name(&p("/opt/amira-solo/ssl/certs/a.example/fullchain.pem", "/opt/amira-solo/ssl/certs/a.example/privkey.pem")).as_deref(), Some("a.example"));
        assert_eq!(helper_name(&p("/opt/amira-solo/ssl/certs/../etc/fullchain.pem", "/opt/amira-solo/ssl/certs/../etc/privkey.pem")), None);
        assert_eq!(helper_name(&p("/opt/amira-solo/ssl/certs/a.example/fullchain.pem", "/opt/amira-solo/ssl/certs/b.example/privkey.pem")), None);
        assert_eq!(helper_name(&p("/etc/ssl/x/fullchain.pem", "/etc/ssl/x/privkey.pem")), None);
        assert_eq!(helper_name(&p("/opt/amira-solo/ssl/certs/A.example/fullchain.pem", "/opt/amira-solo/ssl/certs/A.example/privkey.pem")), None);
    }

    #[test]
    fn a_certificate_copy_is_the_generation_the_helper_names() {
        let out = "cert=/var/lib/amira-solo-certs/a.example/g00000001732271234567/fullchain.pem\nkey=/var/lib/amira-solo-certs/a.example/g00000001732271234567/privkey.pem\n";
        let p = generation_of(out, "/var/lib/amira-solo-certs", "a.example").expect("a generation");
        assert!(p.cert.ends_with("/g00000001732271234567/fullchain.pem") && p.key.ends_with("/g00000001732271234567/privkey.pem"));
        // Two generations, another site's folder, a path that climbs out: refused.
        assert!(generation_of("cert=/var/lib/amira-solo-certs/a.example/g00000001732271234567/fullchain.pem\nkey=/var/lib/amira-solo-certs/a.example/g00000001732271234568/privkey.pem", "/var/lib/amira-solo-certs", "a.example").is_none());
        assert!(generation_of(&out.replace("a.example", "b.example"), "/var/lib/amira-solo-certs", "a.example").is_none());
        assert!(generation_of("cert=/var/lib/amira-solo-certs/a.example/g../../etc/fullchain.pem\nkey=x", "/var/lib/amira-solo-certs", "a.example").is_none());
        assert!(generation_of("", "/var/lib/amira-solo-certs", "a.example").is_none());
    }

    #[test]
    fn a_tenant_site_gets_its_owner_folder_when_the_binary_takes_it() {
        use amira_miraserve::features::Features;
        let site = php("a.example");
        assert_eq!(site_model_with(&site, &[], Features::default()).owner_dir, None, "an older binary: not written");
        let m = site_model_with(&site, &[], Features { owner_dir: true, ..Features::default() });
        assert_eq!(m.owner_dir.as_deref(), Some("/home/usr_a"));
        let text = amira_miraserve::render::render_site(&m, &amira_miraserve::PanelPaths::default()).expect("rendered");
        assert!(text.contains("owner-dir \"/home/usr_a\""), "{text}");
        let app = StoredSite { kind: StoredKind::Proxy { port: 13501 }, ..php("app.example") };
        assert_eq!(site_model_with(&app, &[], Features { owner_dir: true, ..Features::default() }).owner_dir, None, "an app has no root");
        let outside = StoredSite { kind: StoredKind::Php { username: "usr_a".into(), php_version: "8.3".into(), docroot: "/srv/www".into() }, ..php("b.example") };
        assert_eq!(site_model_with(&outside, &[], Features { owner_dir: true, ..Features::default() }).owner_dir, None);
    }

    /// Owner decision (Solo 1.29 waits for MiraServe 0.1.3): `http "redirect"`
    /// with a valid certificate and HTTPS forced, else `http "serve"` (with
    /// `credentials` for a whole-site password); nothing with an older
    /// binary. Tested with a fake capability until 0.1.3 lands.
    #[test]
    fn plain_http_follows_the_certificate_and_the_force_https_switch() {
        use amira_miraserve::features::Features;
        use amira_miraserve::HttpMode::{Redirect, Serve};
        assert_eq!(http_for(true, true, false), Redirect);
        assert_eq!(http_for(true, true, true), Redirect, "a redirect never carries credentials");
        assert_eq!(http_for(false, true, false), Serve { credentials: false });
        assert_eq!(http_for(true, false, true), Serve { credentials: true });
        assert_eq!(http_for(false, false, true), Serve { credentials: true });

        let on = Features { http_serve: true, basic_auth: true, ..Features::default() };
        let mut site = php("a.example");
        site.host_redirect = Some(StoredHostRedirect { to_www: false, status: 301, keep_query: true });
        // An older binary (0.1.2): no `http` node at all.
        let old = site_model_with(&site, &[], Features::default());
        assert_eq!(old.http, None);
        assert!(!amira_miraserve::render::render_site(&old, &PanelPaths::default()).unwrap().contains("    http "));
        // No certificate: serve, and www goes to http:// (https:// would be the placeholder's error).
        let m = site_model_with(&site, &[], on);
        assert_eq!(m.http, Some(Serve { credentials: false }));
        assert_eq!(m.host_redirect.as_ref().unwrap().target, "http://a.example{uri}");
        // A certificate and HTTPS forced: redirect, www to https://.
        let mut secure = site.clone();
        secure.cert = Some("/opt/amira-solo/ssl/certs/a.example/fullchain.pem".into());
        secure.key = Some("/opt/amira-solo/ssl/certs/a.example/privkey.pem".into());
        let m = site_model_with(&secure, &[], on);
        assert_eq!(m.http, Some(Redirect));
        assert_eq!(m.host_redirect.as_ref().unwrap().target, "https://a.example{uri}");
        let text = amira_miraserve::render::render_site(&m, &PanelPaths::default()).unwrap();
        assert!(text.contains("    http \"redirect\"\n"), "{text}");
        // HTTPS not forced: serve, www still to https:// (the certificate is good).
        secure.force_https = false;
        let m = site_model_with(&secure, &[], on);
        assert_eq!(m.http, Some(Serve { credentials: false }));
        assert_eq!(m.host_redirect.as_ref().unwrap().target, "https://a.example{uri}");
        // A whole-site password on a serve site: credentials=#true.
        secure.protected = vec![StoredProtected { folder: "/".into(), users_file: "/etc/nginx/amira-auth/a/x.htpasswd".into(), realm: "R".into() }];
        let m = site_model_with(&secure, &[], on);
        assert_eq!(m.http, Some(Serve { credentials: true }));
        let text = amira_miraserve::render::render_site(&m, &PanelPaths::default()).unwrap();
        assert!(text.contains("    http \"serve\" credentials=#true\n"), "{text}");
        // …and dropped when it moves to redirect (HTTPS forced again).
        secure.force_https = true;
        let m = site_model_with(&secure, &[], on);
        assert_eq!(m.http, Some(Redirect));
        assert!(!amira_miraserve::render::render_site(&m, &PanelPaths::default()).unwrap().contains("credentials"));
        // A folder's password is not the whole site's: no credentials.
        secure.force_https = false;
        secure.protected[0].folder = "members".into();
        assert_eq!(site_model_with(&secure, &[], on).http, Some(Serve { credentials: false }));

        // Records written before 1.29 (no force_https): HTTPS forced.
        let mut json = serde_json::to_value(php("b.example")).unwrap();
        json.as_object_mut().unwrap().remove("force_https");
        let back: StoredSite = serde_json::from_value(json).unwrap();
        assert!(back.force_https);
    }

    /// The certificate expires, or cannot be carried to MiraServe: the site
    /// serves plain HTTP instead of redirecting to a certificate error, and
    /// the monitor knows when the next one expires.
    #[test]
    fn an_expired_or_lost_certificate_makes_a_redirecting_site_serve() {
        use amira_miraserve::features::Features;
        use amira_miraserve::HttpMode::{Redirect, Serve};
        let on = Features { http_serve: true, ..Features::default() };
        let mut a = php("a.example");
        a.cert = Some("/c/a.pem".into());
        a.key = Some("/c/a.key".into());
        a.host_redirect = Some(StoredHostRedirect { to_www: true, status: 301, keep_query: false });
        let mut b = php("b.example");
        b.cert = Some("/c/b.pem".into());
        b.key = Some("/c/b.key".into());
        let mut c = php("c.example");
        c.cert = Some("/c/c.pem".into());
        c.key = Some("/c/c.key".into());
        let mut sites: Vec<SiteModel> = [&a, &b, &c].iter().map(|s| site_model_with(s, &[], on)).collect();
        assert!(sites.iter().all(|m| m.http == Some(Redirect)));
        let ends = |p: &str| match p {
            "/c/a.pem" => Some(100),
            "/c/b.pem" => Some(500),
            _ => None,
        };
        let next = settle_expiry(&mut sites, ends, 100);
        assert_eq!(sites[0].http, Some(Serve { credentials: false }), "expired at now");
        assert_eq!(sites[0].host_redirect.as_ref().unwrap().target, "http://www.a.example{path}");
        assert_eq!(sites[1].http, Some(Redirect));
        assert_eq!(sites[2].http, Some(Redirect), "unreadable: the helper decides");
        assert_eq!(next, 500, "the next expiry of a redirecting site");
        // b's copy could not be carried: it answers with the placeholder.
        sites[1].tls = None;
        settle_carried(&mut sites);
        assert_eq!(sites[1].http, Some(Serve { credentials: false }));
        assert_eq!(sites[2].http, Some(Redirect));
        // A site without the feature is left alone.
        let mut plain = vec![site_model_with(&b, &[], Features::default())];
        plain[0].tls = None;
        settle_carried(&mut plain);
        assert_eq!(settle_expiry(&mut plain, |_| Some(0), 100), i64::MAX);
        assert_eq!(plain[0].http, None);
        // Not due yet: no reload.
        NEXT_HTTP_FLIP.store(i64::MAX, std::sync::atomic::Ordering::Relaxed);
        http_flip_due();
        assert_eq!(NEXT_HTTP_FLIP.load(std::sync::atomic::Ordering::Relaxed), i64::MAX);
    }

    /// Bench of MiraServe 0.1.2 / fd79962: an owner-dir site beside the
    /// panel's per-site ACME route answers 503 and `check` only warns
    /// (W026); and MiraServe answers server-level webroot tokens only for
    /// hosts of a configured site. So: owner-dir only with the server-level
    /// webroot (then no per-site route), and the pending site always — with
    /// the webroot route-less and without owner-dir. (0.1.2 takes
    /// acme-webroot; the real-binary test serves a pending-only token.)
    #[test]
    fn owner_dir_and_the_per_site_acme_route_are_never_written_together() {
        use amira_miraserve::features::Features;
        let hosts = vec!["mail.a.example".to_owned(), "a.example".to_owned()];
        let a = "a.example".to_owned();
        let taken = vec![&a];
        let panel_for = |webroot: bool| PanelPaths { suspended_root: Some("/opt/s".into()), acme_webroot: (!webroot).then(|| "/opt/amira-solo/acme-challenges".to_owned()) };
        for probed_owner in [false, true] {
            for webroot in [false, true] {
                let uses = Features { owner_dir: owner_dir_on(probed_owner, webroot), acme_webroot: webroot, ..Features::default() };
                let tenant = site_model_with(&php("a.example"), &[], uses);
                let pending = acme_site(&hosts, &taken, "/opt/amira-solo/acme-challenges").expect("the pending site is always written");
                let panel = panel_for(webroot);
                let tenant_text = amira_miraserve::render::render_site(&tenant, &panel).unwrap();
                let pending_text = amira_miraserve::render::render_site(&pending, &panel).unwrap();
                // Never owner-dir in a site that has the per-site route.
                for text in [&tenant_text, &pending_text] {
                    assert!(!(text.contains("owner-dir") && text.contains("acme-challenge/*")), "owner {probed_owner} webroot {webroot}:\n{text}");
                }
                assert!(!pending_text.contains("owner-dir"), "the pending site never has owner-dir");
                assert_eq!(pending_text.contains("acme-challenge/*"), !webroot, "the pending site's route only without the server webroot:\n{pending_text}");
                assert_eq!(tenant_text.contains("owner-dir"), probed_owner && webroot, "tenant owner-dir only with the server webroot");
            }
        }
        let site = acme_site(&hosts, &taken, "/acme").unwrap();
        assert_eq!(site.id, ACME_SITE);
        assert_eq!(site.hosts, vec!["mail.a.example".to_owned()], "only names no site has");
        assert!(site.owner_dir.is_none());
        assert!(acme_site(&[a.clone()], &taken, "/acme").is_none(), "no pending names: no site");
        // Multi-SAN (services::ssl certificate_names: a.example, www and
        // mail.a.example) on 0.1.2 with owner-dir: the mail name, which no
        // site has, gets the route-less pending site; the tenant keeps
        // owner-dir; the whole configuration has no per-site challenge route.
        let uses = Features { owner_dir: owner_dir_on(true, true), acme_webroot: true, ..Features::default() };
        let tenant = site_model_with(&php("a.example"), &[], uses);
        let order = vec!["a.example".to_owned(), "www.a.example".to_owned(), "mail.a.example".to_owned()];
        let taken: Vec<&String> = tenant.hosts.iter().collect();
        let pending = acme_site(&order, &taken, "/opt/amira-solo/acme-challenges").expect("mail.a.example has no site");
        assert_eq!(pending.hosts, vec!["mail.a.example".to_owned()]);
        let mut server = server_model(&rt(), &[]);
        server.acme_webroot = Some("/opt/amira-solo/acme-challenges".into());
        let text = amira_miraserve::render::render_config(&server, &[tenant, pending], &panel_for(true)).unwrap().text;
        assert!(text.contains("site \"mail.a.example\" {") && text.contains("owner-dir \"/home/usr_a\""), "{text}");
        assert!(!text.contains("acme-challenge/*"), "{text}");
        assert_eq!(text.matches("\"a.example\"").count(), 1, "the tenant keeps its own names");
    }

    /// An install with `owner_dir = true`
    /// on a binary that has owner-dir but no server-level acme-webroot (or
    /// no owner-dir at all) is refused, never served without owner-dir.
    #[test]
    fn an_asked_owner_dir_the_binary_cannot_honour_is_refused_not_dropped() {
        use amira_miraserve::features::Features;
        let combined = |owner: bool, webroot: bool| Features { owner_dir: owner_dir_on(owner, webroot), acme_webroot: webroot, ..Features::default() };
        // owner-dir without acme-webroot: refused, with the version.
        let why = owner_dir_refusal(true, combined(true, false), false).expect("refused");
        assert!(why.contains("NOT written") && why.contains("0.1.2 or later") && why.contains("owner_dir"), "{why}");
        // No owner-dir at all: refused too.
        assert!(owner_dir_refusal(true, combined(false, false), false).is_some());
        assert!(owner_dir_refusal(true, combined(false, true), false).is_some());
        // A probe that could not be made: refused, saying so.
        assert!(owner_dir_refusal(true, Features::default(), true).unwrap().contains("could not be asked"));
        // The binary can (0.1.2): written, with owner-dir on.
        assert_eq!(owner_dir_refusal(true, combined(true, true), false), None);
        // Not asked: never refused (owner-dir is then automatic where safe).
        for (o, w) in [(false, false), (true, false), (false, true), (true, true)] {
            assert_eq!(owner_dir_refusal(false, combined(o, w), false), None);
        }
        // Both apply paths refuse before anything is written.
        let src = include_str!("miraserve.rs");
        assert_eq!(src.matches("refuse_unrepresentable(&state)?;\n    refuse_unsafe_owner_dir(rt)?;").count(), 2);
    }

    #[test]
    fn features_decide_what_a_site_gets() {
        use amira_miraserve::features::Features;
        use amira_miraserve::{AccessRule, HeaderAction, HeaderChange, RewriteAction, RewriteRule};
        let mut site = php("a.example");
        site.headers = vec![HeaderChange { action: HeaderAction::Set, name: "Cache-Control".into(), value: "no-store".into() }];
        site.access.insert(String::new(), vec![AccessRule { allow: false, source: "192.0.2.7".into() }]);
        site.access.insert("admin".into(), vec![AccessRule { allow: true, source: "198.51.100.0/24".into() }, AccessRule { allow: false, source: "all".into() }]);
        site.protected = vec![StoredProtected { folder: "members".into(), users_file: "/etc/nginx/amira-auth/x/y.htpasswd".into(), realm: "Members".into() }];
        let mut file_rule = RewriteRule::new("^/x$", RewriteAction::Deny { status: 403 });
        file_rule.if_regular_file = true;
        site.rewrites = vec![file_rule, RewriteRule::new("^/y$", RewriteAction::Deny { status: 404 })];

        let none = site_model_with(&site, &[], Features::default());
        assert!(none.guard.is_empty());
        assert_eq!(none.rewrites.len(), 1, "a rule with a file test is left out for an older binary");

        let r564 = site_model_with(&site, &[], Features { headers: true, file_tests: true, ..Features::default() });
        assert_eq!(r564.guard.headers.len(), 1);
        assert!(r564.guard.access.is_empty() && r564.guard.basic_auth.is_none(), "access and passwords stay off without the switch");
        assert_eq!(r564.rewrites.len(), 2);

        let all = site_model_with(&site, &[], Features { headers: true, file_tests: true, access: true, basic_auth: true, owner_dir: false, reload_json: false, acme_webroot: false, streamed_answers: false, http_serve: false, deny_list: false });
        assert_eq!(all.guard.access, vec![AccessRule { allow: false, source: "192.0.2.7".into() }]);
        assert!(all.guard.basic_auth.is_none(), "a folder's password is never written (site level only)");
        let mut whole = site.clone();
        whole.protected = vec![StoredProtected { folder: "/".into(), users_file: "/etc/nginx/amira-auth/x/y.htpasswd".into(), realm: "Members".into() }];
        let all = site_model_with(&whole, &[], Features { headers: true, file_tests: true, access: true, basic_auth: true, owner_dir: false, reload_json: false, acme_webroot: false, streamed_answers: false, http_serve: false, deny_list: false });
        assert!(all.guard.basic_auth.as_ref().is_some_and(|b| b.realm == "Members"));
        let text = amira_miraserve::render::render_site(&all, &PanelPaths { suspended_root: Some("/opt/s".into()), acme_webroot: None }).unwrap();
        assert!(text.contains("basic-auth \"/etc/nginx/amira-auth/x/y.htpasswd\" realm=\"Members\""), "{text}");
        assert!(!text.contains("/admin/") && !text.contains("198.51.100.0/24"), "no folder list: {text}");
        // The IP blocklist goes in front of the site's own list.
        let mut with = all.clone();
        with_blocklist(&mut with, &["203.0.113.0/24".to_owned()]);
        assert_eq!(with.guard.access.first(), Some(&AccessRule { allow: false, source: "203.0.113.0/24".into() }));
        assert_eq!(with.guard.access.len(), 2);
        // No runtime (Nginx product, tests): nothing is used.
        assert_eq!(uses(), Features::default());
    }

    /// A record the panel cannot read (written by root 0600) is named, and
    /// no configuration is written.
    #[tokio::test]
    async fn an_unreadable_site_record_is_never_skipped_silently() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads every file
        }
        let tmp = tempfile::tempdir().unwrap();
        let mut rt = rt();
        rt.cfg.state_dir = tmp.path().display().to_string();
        save_site(&rt, &php("a.example")).await.unwrap();
        save_site(&rt, &php("b.example")).await.unwrap();
        let state = load_state(&rt).await;
        assert_eq!((state.sites.len(), state.unreadable.len()), (2, 0));
        assert!(refuse_unreadable(&state).is_ok());
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(tmp.path().join("sites/b.example.json"), std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let state = load_state(&rt).await;
        assert_eq!(state.sites.len(), 1);
        assert_eq!(state.unreadable.len(), 1, "{:?}", state.unreadable);
        assert!(state.unreadable[0].contains("b.example.json"));
        let e = refuse_unreadable(&state).unwrap_err().to_string();
        assert!(e.contains("NOT written") && !e.contains("b.example.json"), "the answer names no other site: {e}");
        // A record that does not parse is named the same way.
        std::fs::write(tmp.path().join("sites/c.example.json"), "{ not json").unwrap();
        assert_eq!(load_state(&rt).await.unreadable.len(), 2);
    }

    /// A sites folder that cannot be listed is not an empty list, and a
    /// panel record that cannot be read is not the defaults: no
    /// configuration is written.
    #[tokio::test]
    async fn a_folder_that_cannot_be_listed_is_never_an_empty_one() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root lists every folder
        }
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let mut rt = rt();
        rt.cfg.state_dir = tmp.path().display().to_string();
        save_site(&rt, &php("a.example")).await.unwrap();
        // A folder that is not there yet: no records, nothing unreadable.
        assert!(load_state(&rt).await.unreadable.is_empty());
        std::fs::set_permissions(tmp.path().join("sites"), std::fs::Permissions::from_mode(0o000)).unwrap();
        let state = load_state(&rt).await;
        std::fs::set_permissions(tmp.path().join("sites"), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(state.sites.is_empty());
        assert_eq!(state.unreadable.len(), 1, "{:?}", state.unreadable);
        assert!(refuse_unreadable(&state).is_err(), "a configuration without the sites must not be published");
        // The panel's record.
        std::fs::write(tmp.path().join("panel.json"), "{ not json").unwrap();
        let state = load_state(&rt).await;
        assert_eq!(state.unreadable.len(), 1, "{:?}", state.unreadable);
        assert!(load_panel(&rt).await.is_err());
        // A site record that cannot be read is an error for a change, not "new site".
        std::fs::write(tmp.path().join("sites/b.example.json"), "{ not json").unwrap();
        assert!(load_site(&rt, "b.example").await.is_err());
        assert!(load_site(&rt, "c.example").await.unwrap().is_none());
    }

    #[test]
    fn webmail_answers_on_mail_of_the_panel_hostname_too_unless_a_site_has_that_name() {
        let rt = rt();
        let mut state = State::default();
        state.panel = PanelState { hostname: Some("panel.example.com".into()), webmail_host: Some("webmail.panel.example.com".into()), ..PanelState::default() };
        let site = webmail_site(&rt, &state).expect("webmail");
        assert_eq!(site.hosts, vec!["webmail.panel.example.com".to_owned(), "mail.panel.example.com".to_owned()]);
        state.sites = vec![php("mail.panel.example.com")];
        assert_eq!(webmail_site(&rt, &state).expect("webmail").hosts, vec!["webmail.panel.example.com".to_owned()], "the site keeps its name");
    }

    #[test]
    fn certificate_tokens_come_only_from_the_server_webroot() {
        let site = php("a.example");
        let with = site_model_with(&site, &[], amira_miraserve::features::Features { acme_webroot: true, ..Default::default() });
        assert_eq!(with.rewrites.first().map(|r| (r.pattern.as_str(), r.action.clone())), Some((r"^/\.well-known/acme-challenge/", amira_miraserve::RewriteAction::Deny { status: 404 })));
        let without = site_model_with(&site, &[], amira_miraserve::features::Features::default());
        assert!(without.rewrites.iter().all(|r| !r.pattern.contains("acme-challenge")), "the per-site route serves them without the server webroot");
    }

    #[test]
    fn the_resolver_folder_is_found_only_behind_a_resolved_link() {
        let tree = |l: Option<&str>| resolver_tree(l.map(Path::new));
        // Ubuntu's default (relative), and the absolute forms.
        assert_eq!(tree(Some("../run/systemd/resolve/stub-resolv.conf")), Some(RESOLVED_DIR));
        assert_eq!(tree(Some("/run/systemd/resolve/stub-resolv.conf")), Some(RESOLVED_DIR));
        assert_eq!(tree(Some("/run/systemd/resolve/resolv.conf")), Some(RESOLVED_DIR));
        assert_eq!(tree(Some("/var/run/systemd/resolve/stub-resolv.conf")), Some(RESOLVED_DIR));
        // A plain file (PowerDNS installs), or a link elsewhere: nothing.
        assert_eq!(tree(None), None);
        assert_eq!(tree(Some("/run/resolvconf/resolv.conf")), None);
        assert_eq!(tree(Some("../run/systemd/resolve")), None, "the folder itself is no resolver file");
        assert_eq!(tree(Some("/run/systemd/resolved/x")), None);
        assert_eq!(tree(Some("/run/systemd/resolve/../../../etc/x")), None);
    }

    #[test]
    fn the_resolver_folder_is_a_read_tree_only_on_a_resolved_server() {
        let mut rt = rt();
        let line = |rt: &Runtime| {
            let (server, sites, panel) = build(rt, &State::default(), &[]);
            let text = render::render_config(&server, &sites, &panel).expect("render").text;
            (text.lines().find(|l| l.trim_start().starts_with("read-tree")).unwrap_or_default().trim().to_owned(), server.restart_fingerprint())
        };
        let (without, fp_without) = line(&rt);
        assert_eq!(without, r#"read-tree "/home" "/opt/amira-solo/acme-webroot" "/opt/amira-solo/frontend" "/opt/amira-solo/web" "/var/lib/amira-solo-certs""#);
        rt.resolver_tree = Some(RESOLVED_DIR.to_owned());
        let (with, fp_with) = line(&rt);
        assert_eq!(with, r#"read-tree "/home" "/opt/amira-solo/acme-webroot" "/opt/amira-solo/frontend" "/opt/amira-solo/web" "/run/systemd/resolve" "/var/lib/amira-solo-certs""#);
        assert!(!read_trees(&rt).iter().any(|t| rt.cfg.socket_trees.contains(t)));
        // Newly added: the running server must be restarted once (a reload
        // does not add a grant); the same list again: no restart.
        assert_ne!(fp_with, fp_without);
        assert_eq!(line(&rt).1, fp_with);
        // Never overlapping a socket tree or a configured tree.
        rt.cfg.socket_trees = vec!["/run".into()];
        assert!(!read_trees(&rt).contains(&RESOLVED_DIR.to_owned()));
        rt.cfg.socket_trees = vec!["/run/systemd/resolve/sock".into()];
        assert!(!read_trees(&rt).contains(&RESOLVED_DIR.to_owned()));
        rt.cfg.socket_trees = vec!["/run/php".into()];
        rt.cfg.read_trees.push("/run/systemd/resolve/".into());
        assert_eq!(read_trees(&rt).iter().filter(|t| t.starts_with(RESOLVED_DIR)).count(), 1);
        // Landlock off: no trees at all.
        rt.cfg.landlock = false;
        assert!(line(&rt).0.is_empty());
    }

    #[test]
    fn the_users_folder_is_never_a_read_tree() {
        let mut rt = rt();
        rt.cfg.read_trees = vec!["/home".into(), "/etc/miraserve/auth".into(), "/etc/miraserve/auth/".into()];
        assert_eq!(read_trees(&rt), vec!["/home".to_owned()]);
    }

    fn kdl(state: &State) -> String {
        let rt = rt();
        let (server, sites, panel) = build(&rt, state, &[]);
        let rendered = render::render_config(&server, &sites, &panel).expect("render");
        assert_eq!(rendered.skipped, vec![], "no site may be skipped");
        rendered.text
    }

    #[test]
    fn server_block_has_the_panel_port_landlock_trees_and_the_placeholder_certificate() {
        let text = kdl(&State::default());
        assert!(text.contains("    listen \":443\" protocols=\"h2,h1\"\n    listen \":80\" redirect-https=#true\n    listen \":3080\" protocols=\"h2,h1\"\n"), "{text}");
        assert!(text.contains("        min-version \"1.2\"\n        cert \"/opt/amira-solo/ssl/panel.crt\"\n        key \"/opt/amira-solo/ssl/panel.key\"\n"));
        assert!(text.contains("        landlock #true\n        seccomp \"strict\"\n        read-tree \"/home\" \"/opt/amira-solo/acme-webroot\" \"/opt/amira-solo/frontend\" \"/opt/amira-solo/web\" \"/var/lib/amira-solo-certs\"\n        socket-tree \"/run/php\"\n"), "{text}");
        assert!(text.contains("max-body-bytes \"524288KiB\""));
    }

    #[test]
    fn the_panel_answers_on_its_ip_before_a_hostname_and_proxies_the_api() {
        let text = kdl(&State::default());
        assert!(text.contains("site \"203.0.113.7\" {"), "{text}");
        assert!(text.contains("    root \"/opt/amira-solo/frontend\"\n"));
        for route in ["/api/*", "/.well-known/*", "/register", "/authorize", "/token"] {
            assert!(text.contains(&format!("    route \"{route}\" {{\n        reverse-proxy {{\n            upstream \"http://127.0.0.1:3090\"\n")), "{route} missing in\n{text}");
        }
        assert!(text.contains("try-files \"{path}\" \"{path}/\" \"/index.html\""));

        let mut state = State::default();
        state.panel = PanelState { hostname: Some("panel.example.com".into()), cert: Some("/opt/amira-solo/ssl/p/fullchain.pem".into()), key: Some("/opt/amira-solo/ssl/p/privkey.pem".into()), webmail_host: Some("webmail.example.com".into()), acme_hosts: vec![], local_hosts: vec![], blocklist: vec![], ..PanelState::default() };
        let token = "Zm9vYmFyYmF6cXV4X2Zvby1iYXItYmF6LXF1eF8wMTIzNDU";
        state.terminals = vec![
            StoredTool { port: 10042, token: token.into(), kind: "terminal".into() },
            StoredTool { port: 10007, token: token.into(), kind: "codeserver".into() },
            // A record without a token, a token that is not
            // URL-safe, an unknown kind: no route.
            StoredTool { port: 10050, token: String::new(), kind: "terminal".into() },
            StoredTool { port: 10051, token: "abc/../../etc/passwd-0123456789".into(), kind: "terminal".into() },
            StoredTool { port: 10052, token: token.into(), kind: "shell".into() },
        ];
        let text = kdl(&state);
        assert!(text.contains("site \"panel.example.com\" \"203.0.113.7\" {"));
        assert!(text.contains("site \"webmail.example.com\" \"mail.panel.example.com\" {"), "webmail also on mail.<panel hostname>\n{text}");
        assert!(text.contains("route \"/api/v1/webmail/*\""));
        assert!(
            text.contains(&format!("        rule \"^/terminal/10042/{token}(?:/|$)\" pass=#true\n        rule \"^/(?:terminal|code)/.\" deny=404\n")),
            "a wrong or ended session address is 404, the open ones pass\n{text}"
        );
        assert!(
            text.contains(&format!("    route \"/terminal/10042/{token}/*\" {{\n        reverse-proxy {{\n            upstream \"http://127.0.0.1:10042\"\n            streaming-flush \"immediate\"\n            preserve-host #true\n            strip-prefix #true\n")),
            "the terminal is proxied under its secret prefix, which is removed\n{text}"
        );
        // A code-server record (from before 1.29) gets no route.
        assert!(!text.contains("/code/10007/"), "{text}");
        // The terminal answers in an
        // opaque origin and cannot set a cookie on the panel's name.
        assert!(
            text.contains("        headers {\n            remove \"Set-Cookie\"\n            set \"Content-Security-Policy\" \"sandbox allow-scripts allow-forms allow-modals allow-downloads\"\n            set \"Referrer-Policy\" \"no-referrer\"\n            set \"X-Frame-Options\" \"DENY\"\n        }\n"),
            "{text}"
        );
        assert_eq!(text.matches("strip-prefix #true").count(), 1, "{text}");
        for port in ["10050", "10051", "10052"] {
            assert!(!text.contains(port), "{port} has no usable token or type\n{text}");
        }
        assert_eq!(text.matches("cert \"/opt/amira-solo/ssl/p/fullchain.pem\"").count(), 2, "panel and webmail share the certificate");
    }

    #[test]
    fn hosted_sites_are_sorted_and_carry_their_flags() {
        let mut wp = php("b.example");
        wp.wordpress = true;
        wp.front_controllers = vec!["/".into()];
        wp.cert = Some("/opt/amira-solo/ssl/certs/b.example/fullchain.pem".into());
        wp.key = Some("/opt/amira-solo/ssl/certs/b.example/privkey.pem".into());
        wp.error_pages.insert(404, "/opt/amira-solo/web/error-pages/b.example/404.html".into());
        // A path inside the account's home (an older record) is never written.
        wp.error_pages.insert(500, "errors/500.html".into());
        let mut off = php("off.example");
        off.enabled = false;
        let mut gone = php("gone.example");
        gone.suspended = true;
        let app = StoredSite { kind: StoredKind::Proxy { port: 13501 }, ..php("app.example") };
        let lb_site = StoredSite { kind: StoredKind::Proxy { port: 8001 }, ..php("lb.example") };
        let state = State {
            sites: vec![wp, off, gone, app, lb_site, php("a.example")],
            lbs: vec![StoredLb { name: "lb_example_main".into(), backends: vec![("10.0.0.5:8001".into(), 1), ("10.0.0.6:8001".into(), 3)], algorithm: "least_conn".into(), health: Some(StoredHealth { path: "/health".into(), interval_secs: 10, timeout_secs: Some(3), retries: Some(2) }), domain: None }],
            ..State::default()
        };
        let text = kdl(&state);
        let pos = |d: &str| text.find(&format!("site \"{d}\" \"www.{d}\" {{")).unwrap_or_else(|| panic!("{d} missing in\n{text}"));
        assert!(pos("a.example") < pos("app.example") && pos("app.example") < pos("b.example") && pos("b.example") < pos("gone.example") && pos("gone.example") < pos("lb.example"));
        assert!(!text.contains("off.example"), "a disabled site is not served");
        assert!(text.contains("fastcgi-pass \"unix:/run/php/php8.3-fpm-usr_a.sock\" timeout=\"60s\" replay-safe-methods=#true\n"), "{text}");
        assert!(text.contains("    preset \"wordpress-hardened\"\n"));
        assert!(text.contains("page 404 \"/opt/amira-solo/web/error-pages/b.example/404.html\""));
        assert!(!text.contains("page 500"), "{text}");
        assert!(text.contains("health-check path=\"/health\" interval=\"10s\" timeout=\"3s\" unhealthy-threshold=2 host=\"lb.example\""), "{text}");
        assert!(text.contains("page 503 \"/opt/amira-solo/web/suspended/index.html\""));
        assert!(text.contains("upstream \"http://127.0.0.1:13501\""));
        assert!(text.contains("upstream \"http://10.0.0.6:8001\" weight=3") && text.contains("lb-policy \"least-conn\""));
        assert!(!text.contains("127.0.0.1:8001"), "the load balancer's backends replace the single port");
    }

    #[test]
    fn acme_names_get_a_block_only_while_no_site_owns_them() {
        let mut state = State::default();
        state.panel.acme_hosts = vec!["panel.example.com".into(), "203.0.113.7".into()];
        let text = kdl(&state);
        assert!(text.contains("// site amira-acme-pending\nsite \"panel.example.com\" {"), "{text}");
        // A certificate order with mail.<domain>: the site block names the
        // domain and www only, so the mail name gets the challenge block.
        let mut state = State { sites: vec![php("a.example")], ..State::default() };
        state.panel.acme_hosts = vec!["a.example".into(), "www.a.example".into(), "mail.a.example".into()];
        let text = kdl(&state);
        assert!(text.contains("// site amira-acme-pending\nsite \"mail.a.example\" {"), "{text}");
        assert_eq!(text.matches("\"a.example\"").count(), 1, "the site keeps its own names");
        assert!(text.contains("route \"/.well-known/acme-challenge/*\" {\n        root \"/opt/amira-solo/acme-webroot\""));
    }

    /// One running, one queued, the rest absorbed.
    #[test]
    fn scheduled_reloads_coalesce_to_one_running_and_one_queued() {
        let mut c = Coalescer::default();
        assert!(c.request(), "the first request starts the worker");
        assert!(!c.request() && !c.request(), "while it waits, later requests are absorbed");
        c.begin();
        assert!(!c.request(), "a request while it reloads is queued, no second worker");
        assert!(!c.request(), "…and absorbed by that queued one");
        assert!(c.finish(), "the worker reloads once more for the queued request");
        c.begin();
        assert!(!c.finish(), "nothing queued: the worker stops");
        assert!(c.request(), "the next request starts a worker again");
    }

    /// A failed first apply stays the
    /// startup activation — retried during the fence; after a success the
    /// next apply under the fence waits.
    #[test]
    fn a_failed_first_apply_is_retried_under_the_fence() {
        let g = ApplyGate::new();
        assert_eq!(g.decide(true), Decision::Apply, "the startup activation runs during the fence");
        g.applied(false);
        assert_eq!(g.decide(true), Decision::Apply, "it failed: the next caller tries again");
        g.applied(true);
        assert_eq!(g.decide(true), Decision::Defer { start_waiter: true }, "after the success: deferred, one waiter");
        assert_eq!(g.decide(true), Decision::Defer { start_waiter: false }, "…and only one");
        assert_eq!(g.decide(false), Decision::Apply, "no fence: applied at once");
    }

    /// The decision is taken under the lock;
    /// two callers at start cannot both be "the first".
    #[tokio::test]
    async fn concurrent_startup_callers_do_not_both_pass_as_the_first() {
        let g = std::sync::Arc::new(ApplyGate::new());
        let lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
        let applied = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let (g, lock, applied) = (g.clone(), lock.clone(), applied.clone());
            tasks.push(tokio::spawn(async move {
                let _held = lock.lock().await;
                let d = g.decide(true);
                if d == Decision::Apply {
                    tokio::task::yield_now().await;
                    applied.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    g.applied(true);
                }
                d
            }));
        }
        let mut decisions = Vec::new();
        for t in tasks {
            decisions.push(t.await.unwrap());
        }
        assert_eq!(applied.load(std::sync::atomic::Ordering::SeqCst), 1, "{decisions:?}");
        assert!(decisions.contains(&Decision::Defer { start_waiter: true }));
    }

    /// The deferred apply stays pending until
    /// it succeeds, retried with backoff; it waits for the fence first.
    #[tokio::test]
    async fn a_deferred_apply_that_fails_once_is_retried_until_it_succeeds() {
        let g = ApplyGate::new();
        g.applied(true);
        assert_eq!(g.decide(true), Decision::Defer { start_waiter: true });
        let fence_checks = std::cell::Cell::new(0);
        let fenced = || {
            fence_checks.set(fence_checks.get() + 1);
            fence_checks.get() <= 2
        };
        let attempts = std::cell::Cell::new(0);
        let sleeps = std::cell::RefCell::new(Vec::new());
        run_deferred(
            &g,
            fenced,
            || {
                attempts.set(attempts.get() + 1);
                let n = attempts.get();
                let pending = g.deferred_pending();
                async move {
                    assert!(pending, "still pending while it runs");
                    if n == 1 { Err(AppError::SystemCommand("reload refused".into())) } else { Ok(()) }
                }
            },
            |d| {
                sleeps.borrow_mut().push(d.as_secs());
                async {}
            },
        )
        .await;
        assert_eq!(attempts.get(), 2, "failed once, then succeeded");
        assert!(!g.deferred_pending(), "pending only until the success");
        assert_eq!(*sleeps.borrow(), vec![10, 10, 10], "two waits for the fence, one backoff after the failure");
        assert_eq!(g.decide(true), Decision::Defer { start_waiter: true }, "a later apply under a fence starts a new waiter");
    }

    /// MiraServe 0.1.2 (bundled with 1.29): half the pool's workers may
    /// stream a PHP answer above 32 MiB at once, at least one.
    #[test]
    fn the_streamed_answer_cap_is_half_the_pool() {
        for (children, n) in [(None, 1), (Some(1), 1), (Some(2), 1), (Some(3), 1), (Some(4), 2), (Some(8), 4), (Some(16), 8), (Some(64), 32), (Some(-5), 1)] {
            assert_eq!(streamed_answers_for(children), n, "{children:?}");
        }
        // From a pool file the panel writes (the RAM/CPU sizing).
        let pool = crate::services::nginx::php_fpm_pool_config("usr_a", "8.3", 8, 512, true);
        assert_eq!(streamed_answers_for(crate::services::nginx::pool_size_of(&pool).0), 4);
    }

    /// The route timeout follows the site's max_execution_time (never below
    /// the 60 s of before, at most MiraServe's 300 s; 0 = no limit).
    #[test]
    fn the_php_route_timeout_follows_max_execution_time() {
        assert_eq!(php_route_timeout(None), 60);
        assert_eq!(php_route_timeout(Some(30)), 60);
        assert_eq!(php_route_timeout(Some(120)), 120);
        assert_eq!(php_route_timeout(Some(600)), 300);
        assert_eq!(php_route_timeout(Some(0)), 300);
        assert_eq!(ini_max_execution_time("[PATH=/home/usr_a/public_html/a.com]\nmemory_limit = 256M\nmax_execution_time = 180\n"), Some(180));
        assert_eq!(ini_max_execution_time("; max_execution_time = 5\nmax_execution_time=30\n"), Some(30));
        assert_eq!(ini_max_execution_time("memory_limit = 1G\n"), None);
        // An inline comment.
        assert_eq!(ini_max_execution_time("max_execution_time = 180 ; slow imports\n"), Some(180));
        assert_eq!(ini_max_execution_time("max_execution_time=\"240\"\n# max_execution_time = 1\n"), Some(240));
    }

    #[test]
    fn cloudflare_ranges_are_passed_and_too_wide_ones_dropped() {
        let server = server_model(&rt(), &["173.245.48.0/20".into(), "0.0.0.0/0".into(), "2400:cb00::/32".into()]);
        assert_eq!(server.limits.trusted_proxies, ["173.245.48.0/20", "2400:cb00::/32"]);
    }

    #[test]
    fn names_that_could_leave_the_state_folder_are_refused() {
        for bad in ["../x", ".hidden", "a/b", "a b", "", "a..b"] {
            assert!(safe_name(bad).is_err(), "{bad:?}");
        }
        assert_eq!(safe_name("Example.COM").unwrap(), "example.com");
    }

    /// The file Solo writes for a panel, webmail, a terminal session and every
    /// kind of hosted site, judged by the real `miraserve check --strict --fs`
    /// with Landlock on: not one error, not one warning. Skipped (with a
    /// message) when there is no miraserve binary: set MIRASERVE_BIN.
    #[test]
    fn what_solo_writes_passes_the_real_strict_check() {
        let bin = std::env::var_os("MIRASERVE_BIN")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join("miraserve/target/release/miraserve")))
            .filter(|p| p.is_file());
        let Some(bin) = bin else {
            eprintln!("SKIPPED: no miraserve binary (set MIRASERVE_BIN=/path/to/miraserve)");
            return;
        };
        let tmp = tempfile::Builder::new().prefix("amira-ms-solo-").tempdir_in("/tmp").unwrap();
        let p = |rel: &str| tmp.path().join(rel).to_string_lossy().into_owned();
        for d in ["conf", "ssl", "run", "frontend", "web/suspended", "acme-webroot/.well-known/acme-challenge", "home/usr_a/public_html/a.example/errors", "home/usr_a/public_html/b.example", "home/usr_a/public_html/gone.example"] {
            std::fs::create_dir_all(tmp.path().join(d)).unwrap();
        }
        std::fs::write(tmp.path().join("frontend/index.html"), "panel").unwrap();
        std::fs::write(tmp.path().join("web/suspended/index.html"), "suspended").unwrap();
        std::fs::write(tmp.path().join("home/usr_a/public_html/a.example/errors/404.html"), "404").unwrap();
        let cert = std::process::Command::new(&bin).args(["cert", "generate-dev", "--cert", &p("ssl/panel.crt"), "--key", &p("ssl/panel.key")]).output().unwrap();
        assert!(cert.status.success());

        let mut cfg = MiraserveConfig::default();
        cfg.panel_port = Some(3080);
        // What the installer writes: the addresses of the server. An entry
        // MiraServe would refuse is dropped, not written.
        cfg.panel_hosts = vec!["203.0.113.7".into(), "[2001:db8::7]".into(), "not a name".into(), "[2001:0db8::9]".into(), "guessed.example.com".into()];
        cfg.frontend_dir = p("frontend");
        cfg.suspended_root = p("web/suspended");
        cfg.acme_webroot = p("acme-webroot");
        cfg.default_cert = p("ssl/panel.crt");
        cfg.default_key = p("ssl/panel.key");
        cfg.read_trees = vec![p("home"), p("ssl"), p("frontend"), p("web"), p("acme-webroot")];
        cfg.socket_trees = vec![p("run")];
        let rt = Runtime { cfg, backend_port: 3090, home_base: p("home"), resolver_tree: None };

        let site = |domain: &str| StoredSite {
            kind: StoredKind::Php { username: "usr_a".into(), php_version: "8.3".into(), docroot: p(&format!("home/usr_a/public_html/{domain}")) },
            ..php(domain)
        };
        let mut plain = site("a.example");
        plain.error_pages.insert(404, "errors/404.html".into());
        // The Redirects page: a page, a folder, and www to the bare domain.
        plain.redirects = vec![
            StoredRedirect { source: "/old-page".into(), target: "/new-page?{query}".into(), status: 302 },
            StoredRedirect { source: "/blog/*".into(), target: "https://blog.example.com/{rest}".into(), status: 301 },
        ];
        plain.host_redirect = Some(StoredHostRedirect { to_www: false, status: 301, keep_query: true });
        // A redirect with a regular expression, and rules from a .htaccess import.
        plain.regex_redirects = vec![amira_miraserve::RewriteRule::new(r"^/item/(\d+)\.html$", amira_miraserve::RewriteAction::Redirect { target: "https://shop.example.com/p/$1".into(), status: 302 })];
        let mut front = amira_miraserve::RewriteRule::new("^/(?s:.*?).", amira_miraserve::RewriteAction::To { path: "/index.php".into() });
        front.if_not_file = true;
        let mut bots = amira_miraserve::RewriteRule::new(r"^/(?:.*/)?[^/]*\.(php|phtml)$", amira_miraserve::RewriteAction::Deny { status: 403 });
        bots.header = Some(amira_miraserve::HeaderCond { name: "User-Agent".into(), pattern: "(?i:bot)|(?:^Evil \"x\")".into() });
        bots.conds = vec![amira_miraserve::RewriteCond::header("Cookie", "logged_in", true), amira_miraserve::RewriteCond::host(r"(?i)^www\.", true)];
        let mut uploads = amira_miraserve::RewriteRule::new("^/(.*)$", amira_miraserve::RewriteAction::To { path: "/index.php?q=$1".into() });
        uploads.if_not_regular_file = true;
        plain.rewrites = vec![amira_miraserve::RewriteRule::new("^/static/", amira_miraserve::RewriteAction::Pass), bots, front, uploads];
        // Hotlink protection, with an extra allowed domain.
        plain.hotlink = Some(StoredHotlink { allowed_domains: vec!["cdn.partner.example".into()], extensions: vec!["jpg".into(), "png".into()], allow_empty_referrer: true, redirect_url: None });
        let mut wp = site("b.example");
        // …and the other direction: the bare domain to www.
        wp.host_redirect = Some(StoredHostRedirect { to_www: true, status: 302, keep_query: false });
        wp.wordpress = true;
        wp.front_controllers = vec!["/".into(), "/shop".into()];
        wp.cert = Some(p("ssl/panel.crt"));
        wp.key = Some(p("ssl/panel.key"));
        let mut gone = site("gone.example");
        gone.suspended = true;
        let app = StoredSite { kind: StoredKind::Proxy { port: 13501 }, ..php("app.example") };
        let lb_site = StoredSite { kind: StoredKind::Proxy { port: 8001 }, ..php("lb.example") };
        let state = State {
            sites: vec![plain, wp, gone, app, lb_site],
            lbs: vec![StoredLb { name: "lb_example_main".into(), backends: vec![("10.0.0.5:8001".into(), 1), ("10.0.0.6:8001".into(), 3)], algorithm: "least_conn".into(), health: Some(StoredHealth { path: "/health".into(), interval_secs: 10, timeout_secs: Some(3), retries: Some(2) }), domain: None }],
            terminals: vec![StoredTool { port: 10042, token: "Zm9vYmFyYmF6cXV4X2Zvby1iYXItYmF6".into(), kind: "terminal".into() }, StoredTool { port: 10043, token: "Zm9vYmFyYmF6cXV4X2Zvby1iYXItYmF6".into(), kind: "codeserver".into() }],
            panel: PanelState { hostname: Some("panel.example.com".into()), cert: Some(p("ssl/panel.crt")), key: Some(p("ssl/panel.key")), webmail_host: Some("webmail.example.com".into()), acme_hosts: vec!["new.example.com".into()], local_hosts: vec!["[2001:db8::7]".into(), "[2001:db8::77]".into()], blocklist: vec![], ..PanelState::default() },
            unreadable: vec![],
        };
        // PHP sockets live under the socket tree of this fixture, not /run/php.
        // No trusted proxy at all (Cloudflare trust switched off, no tunnel):
        // MiraServe then warns about the panel-port listener (W021).
        let (server, mut sites, panel) = build(&rt, &state, &[]);
        for s in &mut sites {
            if let SiteKind::Php { fpm_socket, .. } = &mut s.kind {
                *fpm_socket = fpm_socket.replace("/run/php/", &format!("{}/", p("run")));
            }
        }
        let rendered = render::render_config(&server, &sites, &panel).unwrap();
        assert_eq!(rendered.skipped, vec![]);
        assert_eq!(rendered.spans.len(), 8, "panel, webmail, 5 sites, ACME names");
        assert_eq!(rendered.spans.iter().map(|s| s.blocks).sum::<usize>(), 10, "two sites have a block for the name that redirects");
        let text = &rendered.text;
        assert!(text.contains("site \"panel.example.com\" \"203.0.113.7\" \"[2001:db8::7]\" \"[2001:db8::77]\" {\n"), "the panel answers on its IPv6 addresses too — also one only the machine knows (not in panel_hosts)\n{text}");
        assert!(text.contains("site \"a.example\" {\n") && text.contains("site \"www.a.example\" {\n") && text.contains("        redirect \"https://a.example{uri}\"\n"), "{text}");
        assert!(text.contains("site \"www.b.example\" {\n") && text.contains("site \"b.example\" {\n") && text.contains("        redirect \"https://www.b.example{path}\" status=302\n"), "{text}");
        assert!(text.contains("    route \"/blog/*\" {\n        redirect \"https://blog.example.com/{rest}\"\n    }\n"), "{text}");
        assert!(text.contains("    index \"index.php\" \"index.html\" \"index.htm\"\n"), "{text}");
        // The certificate authority's path first, the owner's regex redirect, hotlink protection, then the imported rules.
        let own = text.find("site \"a.example\" {\n").expect("the site");
        let rw = own + text[own..].find("    rewrite {\n").expect("rewrite block");
        let block = &text[rw..rw + text[rw..].find("\n    }\n").unwrap()];
        let order: Vec<usize> = ["acme-challenge/\" pass=#true", "redirect=\"https://shop.example.com/p/$1\" status=302", "not-header \"Referer\" \"(?i)^https?://(?:a\\\\.example|www\\\\.a\\\\.example|cdn\\\\.partner\\\\.example)(?:[/:]|$)\"", "rule \"^/static/\" pass=#true", "deny=403 header=\"User-Agent=", "not-host \"(?i)^www", "to=\"/index.php\" if-not-file=#true", "if-not-regular-file=#true"].iter().map(|needle| block.find(needle).unwrap_or_else(|| panic!("{needle} missing in\n{block}"))).collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]), "{block}");
        // Every site that serves files (static, PHP; the panel and
        // webmail too) has a block — its last rule refuses hidden paths, as
        // the Nginx product's `location ~ /\.(?!well-known)`. Proxies have none.
        let hidden = format!("rule {} deny=403\n", amira_miraserve::kdl::string("p", &amira_miraserve::render::hidden_path_pattern()).unwrap());
        // Five such blocks, and the one of www.a.example (it redirects): the
        // site's refusal rules (hotlink, the User-Agent rule) before its redirect.
        assert_eq!(text.matches("    rewrite {\n").count(), 6, "{text}");
        assert_eq!(text.matches(hidden.as_str()).count(), 5, "every block has the hidden-path rule (the panel's too)\n{text}");
        let www = text.find("site \"www.a.example\" {\n").expect("the names that redirect");
        let www_block = &text[www..www + text[www..].find("\n}\n").unwrap()];
        // The owner's regex redirect and the imported `RewriteRule ^static/ - [L]`
        // stay as passes in their places (exceptions to the later refusals).
        let refusals: Vec<usize> = ["    rewrite {\n", "acme-challenge/\" pass=#true", "rule \"^/item/(\\\\d+)\\\\.html$\" pass=#true", "not-header \"Referer\"", "rule \"^/static/\" pass=#true", "deny=403 header=\"User-Agent=", "    route \"/.well-known/acme-challenge/*\"", "redirect \"https://a.example{uri}\""].iter().map(|needle| www_block.find(needle).unwrap_or_else(|| panic!("{needle} missing in\n{www_block}"))).collect();
        assert!(refusals.windows(2).all(|w| w[0] < w[1]), "{www_block}");
        assert!(!www_block.contains(hidden.as_str()) && !www_block.contains("if-not-file") && !www_block.contains("shop.example.com"), "{www_block}");
        // Right after the certificate authority's path, before the owner's and the imported rules.
        assert!(block.find(hidden.as_str()).unwrap() < block.find("redirect=\"https://shop.example.com/p/$1\" status=302").unwrap(), "{block}");
        assert!(block.find("acme-challenge/\" pass=#true").unwrap() < block.find(hidden.as_str()).unwrap(), "{block}");
        let file = tmp.path().join("conf/miraserve.kdl");
        std::fs::write(&file, &rendered.text).unwrap();
        let out = std::process::Command::new(&bin).args(["check", "--strict", "--fs", "--format", "json"]).arg(&file).output().unwrap();
        let report = amira_miraserve::check::parse_report(&String::from_utf8_lossy(&out.stdout)).expect("json report");
        // The only warnings: TLS 1.2 accepted server-wide (W002, the default),
        // the load balancer's two backends on another machine over plain
        // HTTP (W005), and the panel-port listener without a trusted proxy
        // (W021). The panel accepts all three.
        assert_eq!(report.errors, vec![], "\n{}", rendered.text);
        // (No W021 for the panel-port listener since MiraServe e9131dd.)
        let mut codes: Vec<&str> = report.warnings.iter().map(|w| w.code.as_str()).collect();
        codes.sort_unstable();
        assert_eq!(codes, ["W002", "W005", "W005"], "{:?}", report.warnings);
        // The key path of a warning leads back to the site (the load
        // balancer is the 9th block: two sites before it wrote two blocks).
        let w005 = report.warnings.iter().find(|w| w.code == "W005").unwrap();
        assert_eq!(w005.site_index().and_then(|i| rendered.site_at_block(i)), Some("lb.example"), "{w005:?}");
        assert!(report.blocking(&accepted_warnings(&server)).is_empty());
    }

    /// The error-page rules: a page is read with no symbolic
    /// link on the way, as a plain, non-empty, small file — anything else is
    /// refused with a reason, and nothing is copied.
    #[tokio::test]
    async fn an_error_page_is_copied_only_when_it_is_a_plain_file_in_the_site() {
        let tmp = tempfile::Builder::new().prefix("amira-ms-ep-").tempdir_in("/tmp").unwrap();
        let docroot = tmp.path().join("home/usr_a/public_html/a.example");
        std::fs::create_dir_all(docroot.join("errors")).unwrap();
        std::fs::create_dir_all(tmp.path().join("secret")).unwrap();
        std::fs::write(docroot.join("errors/404.html"), "<h1>not here</h1>").unwrap();
        std::fs::write(docroot.join("errors/empty.html"), "").unwrap();
        std::fs::write(docroot.join("errors/big.html"), vec![b'x'; MAX_ERROR_PAGE_BYTES as usize + 1]).unwrap();
        std::fs::write(tmp.path().join("secret/key.pem"), "PRIVATE").unwrap();
        std::os::unix::fs::symlink(tmp.path().join("secret/key.pem"), docroot.join("errors/link.html")).unwrap();
        std::os::unix::fs::symlink(tmp.path().join("secret"), docroot.join("linked-dir")).unwrap();
        let root = docroot.to_string_lossy().into_owned();

        assert_eq!(read_tenant_page(None, &root, "/errors/404.html").await.unwrap(), b"<h1>not here</h1>");
        for (path, why) in [
            ("/errors/missing.html", "symbolic link or leaves"),
            ("/errors/link.html", "symbolic link"),
            ("/linked-dir/key.pem", "symbolic link"),
            ("/errors/empty.html", "empty"),
            ("/errors/big.html", "larger than"),
            ("/errors", "not a plain file"),
            ("/../secret/key.pem", "inside the website"),
            ("/.htaccess", "hidden"),
            ("/", "inside the website"),
        ] {
            let err = read_tenant_page(None, &root, path).await.unwrap_err();
            assert!(err.contains(why) || (path == "/errors/missing.html" && err.contains("cannot be opened")), "{path}: {err}");
        }

        // Copies: all or nothing.
        let mut cfg = MiraserveConfig::default();
        cfg.error_pages_dir = tmp.path().join("copies").to_string_lossy().into_owned();
        let rt = Runtime { cfg, backend_port: 3090, home_base: "/home".into(), resolver_tree: None };
        let mut sources = BTreeMap::new();
        sources.insert(404, "/errors/404.html".to_owned());
        sources.insert(500, "/errors/link.html".to_owned());
        let err = copy_error_pages(&rt, "a.example", None, &root, &sources).await.unwrap_err();
        assert!(err.to_string().contains("Error page for 500 (/errors/link.html)"), "{err}");
        assert!(!tmp.path().join("copies/a.example/404.html").exists(), "nothing is copied when one page is refused");

        sources.remove(&500);
        let copies = copy_error_pages(&rt, "a.example", None, &root, &sources).await.unwrap();
        let copy = tmp.path().join("copies/a.example/404.html");
        assert_eq!(copies[&404], copy.to_string_lossy());
        assert_eq!(std::fs::read_to_string(&copy).unwrap(), "<h1>not here</h1>");

        // The account deletes its page, replaces the copy's source by a link:
        // the copy — what MiraServe reads — is untouched.
        std::fs::remove_file(docroot.join("errors/404.html")).unwrap();
        let mut site = php("a.example");
        site.error_pages = copies.clone();
        let mut state = State { sites: vec![site], ..State::default() };
        assert_eq!(usable_error_pages(&rt, &mut state), Vec::<String>::new());
        assert_eq!(state.sites[0].error_pages.len(), 1);

        // The copy itself is gone, or is an old record with a path in the
        // account's home: the page is dropped with a warning, the site stays.
        std::fs::remove_file(&copy).unwrap();
        state.sites[0].error_pages.insert(403, "errors/403.html".into());
        let warnings = usable_error_pages(&rt, &mut state);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings.iter().all(|w| w.starts_with("site a.example: the custom page for error ")));
        assert!(state.sites[0].error_pages.is_empty());
        let (server, sites, panel) = build(&rt, &state, &[]);
        let text = render::render_config(&server, &sites, &panel).unwrap().text;
        assert!(text.contains("site \"a.example\" \"www.a.example\" {") && !text.contains("error-pages"), "the site is written, without the page");
    }

    #[test]
    fn redirects_are_written_before_the_site_and_tls12_is_on_by_default() {
        let mut site = php("a.example");
        site.redirects = vec![StoredRedirect { source: "/old".into(), target: "https://new.example/x".into(), status: 301 }];
        let text = kdl(&State { sites: vec![site], ..State::default() });
        assert!(text.contains("    route \"/old\" {\n        redirect \"https://new.example/x\"\n    }\n"), "{text}");
        assert!(text.find("route \"/old\"").unwrap() < text.find("route \"*.php\"").unwrap());
        assert!(text.contains("    tls {\n        min-version \"1.2\"\n"), "{text}");
        assert!(text.contains("    listen \":443\" protocols=\"h2,h1\"\n") && !text.contains("h3"), "HTTP/3 is off by default: no UDP listener, so no alt-svc either\n{text}");
        let mut on = rt();
        on.cfg.http3 = true;
        let with_h3 = server_model(&on, &[]);
        assert_eq!(with_h3.listeners[0].protocols.first(), Some(&Protocol::H3), "the setting switches it on");
        let server = server_model(&rt(), &[]);
        let accepted = accepted_warnings(&server);
        for code in ["W002", "W005", "W023", "W032"] {
            assert!(accepted.iter().any(|c| c == code), "{code} must be accepted");
        }
        assert!(!accepted.iter().any(|c| c == "W021"), "W021 is not needed since MiraServe e9131dd");
        assert!(!accepted.iter().any(|c| c == "W003"), "Landlock is on: W003 is not accepted");
    }

    /// MiraServe 0.1.8: W035 (the checking process could not confirm
    /// Landlock) is a warning the panel accepts; W033 (one site's PHP
    /// socket) is never accepted: the applier leaves that site out
    /// (amira_miraserve::apply::PER_SITE_WARNINGS); W034 needs
    /// MiraServe's trusted-paths option, which the panel never passes (the
    /// test below looks for the flag in this file and the installer's).
    #[test]
    fn the_warnings_of_miraserve_0_1_8_are_known() {
        let server = server_model(&rt(), &[]);
        assert!(server.sandbox.landlock);
        let accepted = accepted_warnings(&server);
        assert!(accepted.iter().any(|c| c == "W035"), "{accepted:?}");
        for code in ["W033", "W034"] {
            assert!(!accepted.iter().any(|c| c == code), "{code} must not be accepted");
        }
        assert!(amira_miraserve::apply::PER_SITE_WARNINGS.contains(&"W033"));
        let flag = concat!("--trusted", "-paths");
        assert!(!include_str!("miraserve.rs").contains(flag) && !include_str!("../../../../../installer/solo/lib/miraserve.sh").contains(flag));
    }

    /// MiraServe 0.1.8 refuses a path value with white space at either end
    /// (E202). The panel never writes one: document roots with white space
    /// are refused where they are entered (validate_docroot_safe), and no
    /// path value of a generated configuration starts or ends with white space.
    #[test]
    fn a_generated_configuration_never_has_a_padded_path_value() {
        for padded in [" /home/usr_a/public_html/a.example", "/home/usr_a/public_html/a.example ", "/home/usr_a/public_html/a.example\t", "\u{a0}/home/usr_a"] {
            assert!(crate::services::nginx::validate_docroot_safe(padded).is_err(), "{padded:?}");
        }
        let mut wp = php("b.example");
        wp.wordpress = true;
        wp.cert = Some("/var/lib/amira-solo-certs/b.example/fullchain.pem".into());
        wp.key = Some("/var/lib/amira-solo-certs/b.example/privkey.pem".into());
        let mut plain = php("a.example");
        plain.error_pages.insert(404, "errors/404.html".into());
        let app = StoredSite { kind: StoredKind::Proxy { port: 13501 }, ..php("app.example") };
        let mut gone = php("gone.example");
        gone.suspended = true;
        let text = kdl(&State { sites: vec![plain, wp, app, gone], ..State::default() });
        let path_nodes = ["root", "owner-dir", "fastcgi-pass", "read-tree", "socket-tree", "cert", "key", "acme-webroot", "basic-auth", "users-file", "error-pages", "allow-docroot"];
        let mut checked = 0;
        for line in text.lines() {
            let l = line.trim_start();
            let Some(node) = l.split_whitespace().next() else { continue };
            if !path_nodes.contains(&node) {
                continue;
            }
            // Every quoted value on the line (paths are written as plain KDL strings).
            for (i, part) in l.split('"').enumerate() {
                if i % 2 == 1 {
                    checked += 1;
                    assert_eq!(part.trim(), part, "a padded value in {line:?}");
                }
            }
        }
        assert!(checked >= 8, "the configuration has path values to check ({checked})\n{text}");
    }

    #[test]
    fn a_rejected_site_fails_the_call_that_changed_it() {
        *REJECTED.write().unwrap() = vec!["site b.example: E301: site.tls.key '/x/privkey.pem' is missing or unreadable: Permission denied".to_owned()];
        let err = ensure_served("B.example").unwrap_err();
        assert!(err.to_string().contains("Permission denied"), "{err}");
        assert!(ensure_served("a.example").is_ok());
        assert!(ensure_served("sub.b.example").is_ok());
        REJECTED.write().unwrap().clear();
    }

    #[test]
    fn records_survive_a_round_trip_and_old_records_get_defaults() {
        let site = php("a.example");
        let json = serde_json::to_string(&site).unwrap();
        assert_eq!(serde_json::from_str::<StoredSite>(&json).unwrap(), site);
        let minimal: StoredSite = serde_json::from_str(r#"{"domain":"a.example","kind":{"type":"proxy","port":3000}}"#).unwrap();
        assert!(minimal.enabled && !minimal.suspended && minimal.cert.is_none());
    }
}

#[cfg(test)]
mod guard_tests {

    /// An apply clears the owed marker only when nothing was marked after
    /// it read its inputs; a later mark always stays.
    /// The cap refuses only what a change makes worse: a site over it
    /// already whose count shrinks or stays is not refused; a new one, or
    /// one that grows, is.
    #[test]
    fn only_a_site_the_change_puts_over_the_cap_is_refused() {
        assert_eq!(rule_count_of("invalid site: 210 rewrite rules: MiraServe takes at most 200 per site"), Some(210));
        assert_eq!(rule_count_of("a regular expression MiraServe does not take"), None);
        let m = |v: &[(&str, Option<usize>)]| -> BTreeMap<String, (Option<usize>, String)> { v.iter().map(|(id, n)| ((*id).to_owned(), (*n, format!("{id} ({n:?})")))).collect() };
        let before = m(&[("a.test", Some(210))]);
        assert!(newly_over(&before, &m(&[("a.test", Some(209))])).is_empty(), "a removal on a site over the cap");
        assert!(newly_over(&before, &m(&[("a.test", Some(210))])).is_empty(), "another site's change");
        assert_eq!(newly_over(&before, &m(&[("a.test", Some(211))])).len(), 1, "it grows");
        assert_eq!(newly_over(&before, &m(&[("a.test", Some(210)), ("b.test", Some(201))])), vec!["b.test (Some(201))".to_owned()]);
    }

    /// An Undo of a Guard path adds nothing: the rule cap is not asked.
    #[test]
    fn guard_path_undo_adds_nothing() {
        let v = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(!super::want_added(&v(&["/a", "/b"]), &v(&["/b"])));
        assert!(!super::want_added(&v(&["/a"]), &[]));
        assert!(super::want_added(&v(&["/a"]), &v(&["/a", "/c"])));
    }

    #[tokio::test]
    async fn owed_marker_is_cleared_only_by_the_apply_that_saw_every_mark() {
        let seen = super::mark_lists_owed().await;
        assert!(super::lists_owed());
        // Marked again (an allowlist change) while the apply ran.
        let later = super::mark_lists_owed().await;
        super::clear_lists_owed_if(seen).await;
        assert!(super::lists_owed(), "a mark after the apply read its inputs stays");
        super::clear_lists_owed_if(later).await;
        assert!(!super::lists_owed());
        // Never cleared by "no generation".
        super::mark_lists_owed().await;
        super::clear_lists_owed_if(0).await;
        assert!(super::lists_owed());
        let g = super::owed_generation();
        super::clear_lists_owed_if(g).await;
        assert!(!super::lists_owed());
    }

    use super::*;
    use crate::services::ip_filters::GuardRefs;
    use amira_miraserve::model::DenyList;

    fn site() -> SiteModel {
        let mut m = SiteModel::new("a.test", vec!["a.test".into()], SiteKind::Static { root: "/home/u/public_html/a.test".into(), spa_fallback: false });
        m.rewrites = vec![amira_miraserve::RewriteRule::new("^/old$", amira_miraserve::RewriteAction::Redirect { target: "/new".into(), status: 301 })];
        m
    }

    fn dl(name: &str, label: &str) -> DenyList {
        DenyList { path: format!("/etc/miraserve/lists/{name}.list"), label: label.into() }
    }

    /// A hosted site names the shared lists and its own, and carries the
    /// refusal rules in front of its own rewrite rules.
    #[test]
    fn a_hosted_site_gets_the_lists_and_the_rules_in_front() {
        let mut refs = GuardRefs { every_site: vec![dl("feeds-1", "feeds"), dl("blocks-2", "blocks")], exempt: Some("/etc/miraserve/lists/exempt-3.list".into()), ..GuardRefs::default() };
        refs.sites.insert("a.test".into(), vec![dl("site-4", "site")]);
        let mut ua = amira_miraserve::RewriteRule::new("^/", amira_miraserve::RewriteAction::Deny { status: 403 });
        ua.label = Some("bp-9".into());
        refs.rules_every = vec![ua.clone()];
        let mut m = site();
        with_guard(&mut m, &refs, "a.test");
        assert_eq!(m.deny_lists.iter().map(|d| d.label.as_str()).collect::<Vec<_>>(), vec!["feeds", "blocks", "site"]);
        assert_eq!(m.rewrites.len(), 2);
        assert_eq!(m.rewrites[0], ua, "the refusal comes first");
        let mut other = site();
        with_guard(&mut other, &refs, "b.test");
        assert_eq!(other.deny_lists.len(), 2, "another site: only the shared lists");
        // The record without lists is written as before (no key at all).
        let p = PanelState::default();
        let json = serde_json::to_string(&p).unwrap();
        assert!(!json.contains("guard"), "{json}");
    }

    /// The AI Security Guard's denied paths: the file exactly, or a folder
    /// and everything below it, in front of the site's own rules; labelled
    /// only where MiraServe takes labels; unsafe paths never.
    #[test]
    fn guard_paths_become_refusal_rules() {
        let paths = vec!["/.env".to_owned(), "/.git/".to_owned(), "/a b".to_owned(), "/.env".to_owned()];
        let rules = guard_path_rules(&paths, true);
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].pattern, "^/\\.env$");
        assert_eq!(rules[1].pattern, "^/\\.git(/|$)");
        assert!(rules.iter().all(|r| r.action == amira_miraserve::RewriteAction::Deny { status: 403 }));
        assert_eq!(rules[0].label.as_deref(), Some("guard-1"));
        assert!(guard_path_rules(&paths, false).iter().all(|r| r.label.is_none()));
        let re = regex_lite::Regex::new(&rules[1].pattern).unwrap();
        assert!(re.is_match("/.git") && re.is_match("/.git/config") && !re.is_match("/.gitignore"));
        let mut m = site();
        with_guard_paths(&mut m, &paths, true);
        assert_eq!(m.rewrites.len(), 3);
        assert_eq!(m.rewrites[2].pattern, "^/old$");
        // The rendered site carries them (a deny rule needs no document root).
        let text = render::render_site(&m, &PanelPaths::default()).unwrap();
        assert!(text.contains("rule \"^/\\\\.env$\" deny=403 label=\"guard-1\""), "{text}");
    }
}
