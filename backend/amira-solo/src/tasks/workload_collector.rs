//! Per-workload resource collector (Monitoring → Apps & services).
//!
//! The Solo port of Amira Pro's `amira-daemon::workload_collector`, kept
//! behaviourally the same (same table, same kinds, same CPU / memory
//! accounting). Every 60 s it records what uses the server, one row per
//! workload in `workload_metrics` (migration 20261101002000):
//!
//! * **Docker containers** — from cgroup v2 (`/sys/fs/cgroup/system.slice/
//!   docker-<id>.scope`: `cpu.stat`, `memory.current`, `memory.stat`,
//!   `memory.max`, all world-readable) plus the container's own
//!   `/proc/<pid>/net/dev` for network. That needs no sudo and also sees
//!   Compose services, which `docker stats` (sudoers: `amira_*` names only)
//!   cannot. Container ids are named from `docker_containers.container_id`;
//!   ids it does not know are looked up at most every 10 minutes through the
//!   existing read-only sudo shapes (`guard-kill.sh docker-list`, which gives
//!   each running container's name and Compose project, and `docker stats
//!   --no-stream --format {{json .}} amira_*` for a Docker-page app whose
//!   stored id is stale). A Compose service of a site is named
//!   `<domain>/<service>` (Solo keeps no stack table: the project name is
//!   derived from the site, `mcp::tools::deploy::compose_project_name`).
//!   Without cgroup v2 the collector falls back to `docker stats` per running
//!   Docker-page container.
//! * **The owner's processes** — one pass over `/proc`, processes grouped by
//!   their `usr_*` owner and by runtime (PHP-FPM, Node.js, Python, other).
//!   App processes are named after their app (`amira-app-<user>-<name>` unit,
//!   `~/apps/<name>/` or `~/public_html/<domain>/` in the command line).
//!   Processes inside a container (docker/containerd cgroup) are skipped, so
//!   nothing is counted twice.
//! * **Shared services** — Nginx, the PHP-FPM masters, MySQL, both
//!   PostgreSQL clusters, Postfix / Dovecot / Rspamd / ClamAV, the panel,
//!   Redis, the Docker engine and "Other system".
//!
//! CPU is a percentage of ONE core from utime+stime deltas between samples.
//! A process that exits between two samples is still counted: when its
//! parent reaps it the CPU moves into the parent's cutime+cstime, and the
//! part already counted for the child is subtracted (see [`cpu_deltas`]).
//! Memory is RSS (shared pages of forked PHP workers are counted per
//! process — PSS would need ptrace access to other users' processes).
//!
//! On every hour change the previous complete hours are rolled up into
//! hourly rows (resolution 3600) and old rows are pruned: minute rows after
//! 48 h, hourly rows after 30 days.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, Timelike, Utc};
use sqlx::PgPool;
use uuid::Uuid;

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

/// Sampling interval.
pub const INTERVAL_SECS: u64 = 60;

/// How often ids nothing in the database names are looked up again.
const NAME_LOOKUP_EVERY: Duration = Duration::from_secs(600);

/// Root-owned guard helper; its `docker-list` verb is read-only
/// (installer/guard-kill.sh, sudoers rule in installer/solo/lib/sudoers.sh).
const GUARD_HELPER: &str = "/usr/local/lib/amira-solo/guard-kill.sh";

const CGROUP_ROOT: &str = "/sys/fs/cgroup";

// ── Workloads ───────────────────────────────────────────────────────────

/// What a workload is; stored as `workload_metrics.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Docker,
    Php,
    Node,
    Python,
    AccountOther,
    Database,
    Web,
    Mail,
    Panel,
    System,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Docker => "docker",
            Kind::Php => "php",
            Kind::Node => "node",
            Kind::Python => "python",
            Kind::AccountOther => "account_other",
            Kind::Database => "database",
            Kind::Web => "web",
            Kind::Mail => "mail",
            Kind::Panel => "panel",
            Kind::System => "system",
        }
    }

    /// Row name of an account's processes that no app claims.
    fn default_name(self) -> &'static str {
        match self {
            Kind::Php => "PHP",
            Kind::Node => "Node.js",
            Kind::Python => "Python",
            _ => "Other processes",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct WorkloadKey {
    kind: Kind,
    account_id: Option<Uuid>,
    name: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Usage {
    cpu_pct: f64,
    mem_bytes: u64,
    mem_limit_bytes: Option<u64>,
    net_rx_bps: Option<f64>,
    net_tx_bps: Option<f64>,
}

// ── /proc parsing ───────────────────────────────────────────────────────

/// The fields of `/proc/<pid>/stat` the collector uses.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcStat {
    pub comm: String,
    pub ppid: i32,
    pub utime: u64,
    pub stime: u64,
    pub cutime: u64,
    pub cstime: u64,
    /// Clock ticks after boot.
    pub starttime: u64,
    pub rss_pages: u64,
}

/// Parse `/proc/<pid>/stat`. The command name sits in parentheses and may
/// itself contain spaces and `)`, so fields are counted after the LAST `)`.
pub fn parse_stat(s: &str) -> Option<ProcStat> {
    let open = s.find('(')?;
    let close = s.rfind(')')?;
    if close < open {
        return None;
    }
    let comm = s[open + 1..close].to_owned();
    // rest[0] is field 3 (state); field N is rest[N - 3].
    let rest: Vec<&str> = s[close + 1..].split_whitespace().collect();
    if rest.len() < 22 {
        return None;
    }
    let u = |i: usize| rest[i].parse::<u64>().ok();
    // cutime/cstime/rss are signed in the kernel; never negative in practice.
    let signed = |i: usize| rest[i].parse::<i64>().ok().map(|v| v.max(0) as u64);
    Some(ProcStat {
        comm,
        ppid: rest[1].parse().ok()?,
        utime: u(11)?,
        stime: u(12)?,
        cutime: signed(13)?,
        cstime: signed(14)?,
        starttime: u(19)?,
        rss_pages: signed(21)?,
    })
}

/// uid → user name from `/etc/passwd`.
pub fn parse_passwd(s: &str) -> HashMap<u32, String> {
    s.lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let _pw = f.next()?;
            let uid = f.next()?.parse().ok()?;
            Some((uid, name.to_owned()))
        })
        .collect()
}

fn is_hex_id(s: &str) -> bool {
    s.len() >= 12 && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Container id of a process from its `/proc/<pid>/cgroup` (systemd driver
/// `docker-<id>.scope`, cgroupfs driver `/docker/<id>`, containerd/podman
/// scopes). `None` for everything else — including dockerd and containerd
/// themselves (`docker.service`, `containerd.service`).
pub fn container_id_from_cgroup(cgroup: &str) -> Option<&str> {
    for line in cgroup.lines() {
        let path = line.splitn(3, ':').nth(2).unwrap_or(line);
        for seg in path.split('/') {
            for prefix in ["docker-", "cri-containerd-", "libpod-"] {
                if let Some(id) = seg.strip_prefix(prefix).and_then(|r| r.strip_suffix(".scope")) {
                    if is_hex_id(id) {
                        return Some(id);
                    }
                }
            }
        }
        if let Some(pos) = path.find("/docker/") {
            let id = path[pos + 8..].split('/').next().unwrap_or("");
            if is_hex_id(id) {
                return Some(id);
            }
        }
    }
    None
}

/// The systemd unit a process runs in (`lshttpd.service`), from the cgroup
/// v2 line of `/proc/<pid>/cgroup`.
pub fn unit_from_cgroup(cgroup: &str) -> Option<&str> {
    let line = cgroup.lines().find(|l| l.starts_with("0::")).or_else(|| cgroup.lines().next())?;
    let path = line.splitn(3, ':').nth(2)?;
    path.rsplit('/')
        .find(|s| s.ends_with(".service") || s.ends_with(".scope"))
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Runtime of an account process from its command name and argv[0].
pub fn runtime_kind(comm: &str, argv0: &str) -> Kind {
    let names = [comm.to_ascii_lowercase(), basename(argv0).to_ascii_lowercase()];
    for n in &names {
        if n.starts_with("lsphp") || n.starts_with("php") {
            return Kind::Php;
        }
        if n.starts_with("node") || n.starts_with("pm2") || matches!(n.as_str(), "npm" | "npx" | "bun" | "deno" | "next-server") {
            return Kind::Node;
        }
        if n.starts_with("python")
            || ["gunicorn", "uvicorn", "celery", "daphne", "hypercorn", "uwsgi"].iter().any(|p| n.starts_with(p))
        {
            return Kind::Python;
        }
    }
    Kind::AccountOther
}

/// A name made of characters an app / domain name can have.
fn safe_name(s: &str) -> Option<String> {
    let s: String = s.chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')).collect();
    if s.is_empty() || s.len() > 100 || s.starts_with('.') {
        None
    } else {
        Some(s)
    }
}

/// The app a Node.js / Python process belongs to: its `amira-app-<user>-<name>`
/// unit, or `/<user>/apps/<name>/` or `/<user>/public_html/<domain>/` in its
/// command line.
pub fn app_name(user: &str, cmdline: &str, unit: Option<&str>) -> Option<String> {
    if let Some(unit) = unit {
        if let Some(rest) = unit.strip_prefix("amira-app-").and_then(|u| u.strip_suffix(".service")) {
            if let Some(name) = rest.strip_prefix(user).and_then(|r| r.strip_prefix('-')) {
                if let Some(n) = safe_name(name) {
                    return Some(n);
                }
            }
        }
    }
    for dir in ["apps", "public_html"] {
        let needle = format!("/{user}/{dir}/");
        if let Some(pos) = cmdline.find(&needle) {
            if let Some(n) = safe_name(&cmdline[pos + needle.len()..]) {
                return Some(n);
            }
        }
    }
    None
}

/// Who a process belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    /// Runs inside a container (counted from the container's cgroup).
    Container,
    /// A hosting account's process.
    Account { user: String, kind: Kind, app: Option<String> },
    /// A shared service.
    Service { kind: Kind, name: &'static str },
}

/// Classify one process. `cmdline` has NULs replaced by spaces.
pub fn classify(user: &str, comm: &str, cmdline: &str, cgroup: &str) -> Owner {
    if container_id_from_cgroup(cgroup).is_some() {
        return Owner::Container;
    }
    let unit = unit_from_cgroup(cgroup);
    if user.starts_with("usr_") {
        let argv0 = cmdline.split(' ').next().unwrap_or("");
        let kind = runtime_kind(comm, argv0);
        let app = match kind {
            Kind::Node | Kind::Python => app_name(user, cmdline, unit),
            // Binary apps (Go, Rust, ...) run in their own amira-app unit.
            Kind::AccountOther => app_name(user, "", unit),
            _ => None,
        };
        return Owner::Account { user: user.to_owned(), kind, app };
    }
    let (kind, name) = service_of(user, comm, cmdline, unit.unwrap_or(""));
    Owner::Service { kind, name }
}

fn service_of(user: &str, comm: &str, cmdline: &str, unit: &str) -> (Kind, &'static str) {
    let c = comm;
    if user == "mysql" || matches!(c, "mysqld" | "mariadbd") || unit.starts_with("mysql") || unit.starts_with("mariadb") {
        return (Kind::Database, "MySQL");
    }
    if user == "postgres" || c == "postgres" || unit.starts_with("postgresql") {
        // Clusters: postgresql@16-main (panel) and postgresql@16-userdata
        // (the owner's databases, port 5433).
        let customer = unit.contains("userdata") || cmdline.contains("userdata");
        return (Kind::Database, if customer { "PostgreSQL (sites)" } else { "PostgreSQL (panel)" });
    }
    if user == "redis" || c == "redis-server" {
        return (Kind::Database, "Redis");
    }
    if c == "nginx" || unit == "nginx.service" {
        return (Kind::Web, "Nginx");
    }
    // The pool workers run as the owner (counted as the account's PHP); the
    // root master process of every PHP version is the web server's.
    if c.starts_with("php-fpm") || (unit.starts_with("php") && unit.ends_with("-fpm.service")) {
        return (Kind::Web, "PHP-FPM");
    }
    if user == "postfix" || unit.starts_with("postfix") || (c == "master" && cmdline.contains("postfix")) {
        return (Kind::Mail, "Postfix");
    }
    if matches!(user, "dovecot" | "dovenull" | "vmail") || unit == "dovecot.service" || c == "dovecot" {
        return (Kind::Mail, "Dovecot");
    }
    if user == "_rspamd" || c == "rspamd" || unit == "rspamd.service" {
        return (Kind::Mail, "Rspamd");
    }
    if user == "clamav" || matches!(c, "clamd" | "freshclam") || unit.starts_with("clamav") {
        return (Kind::Mail, "ClamAV");
    }
    // The panel, its guard worker and the root helpers it starts (sudo runs
    // them inside amira-solo.service).
    if matches!(user, "amira" | "amira-guard") || (unit.starts_with("amira-solo") && unit.ends_with(".service")) {
        return (Kind::Panel, "Amira panel");
    }
    if user == "pdns" || c.starts_with("pdns_") || unit.starts_with("pdns") {
        return (Kind::System, "PowerDNS");
    }
    if matches!(c, "dockerd" | "containerd" | "docker-proxy") || c.starts_with("containerd-shim") || unit == "docker.service" || unit == "containerd.service" {
        return (Kind::System, "Docker engine");
    }
    (Kind::System, "Other system")
}

// ── CPU deltas ──────────────────────────────────────────────────────────

/// CPU counters of one process at one sample.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProcTicks {
    pub pid: i32,
    pub ppid: i32,
    pub starttime: u64,
    /// utime + stime.
    pub own: u64,
    /// cutime + cstime (reaped children).
    pub kids: u64,
}

/// Clock ticks each current process used since the previous sample.
///
/// * a process seen last time (same pid AND start time): own + kids deltas;
/// * a process born after the previous sample: everything it has;
/// * a process that was already running but not seen (first sample): 0;
/// * a process seen last time that is gone: when its parent reaped it, the
///   parent's `kids` grew by the child's whole lifetime, of which
///   `own + kids` at the previous sample was already counted — that part is
///   subtracted from the parent's `kids` delta (never below zero).
pub fn cpu_deltas(prev: &HashMap<i32, ProcTicks>, prev_uptime_ticks: u64, cur: &[ProcTicks]) -> HashMap<i32, u64> {
    let mut own_d: HashMap<i32, u64> = HashMap::with_capacity(cur.len());
    let mut kids_d: HashMap<i32, u64> = HashMap::with_capacity(cur.len());
    let mut alive: HashSet<(i32, u64)> = HashSet::with_capacity(cur.len());
    for p in cur {
        alive.insert((p.pid, p.starttime));
        let (o, k) = match prev.get(&p.pid) {
            Some(q) if q.starttime == p.starttime => (p.own.saturating_sub(q.own), p.kids.saturating_sub(q.kids)),
            _ if prev_uptime_ticks > 0 && p.starttime >= prev_uptime_ticks => (p.own, p.kids),
            _ => (0, 0),
        };
        own_d.insert(p.pid, o);
        kids_d.insert(p.pid, k);
    }
    for q in prev.values() {
        if alive.contains(&(q.pid, q.starttime)) {
            continue;
        }
        if let Some(k) = kids_d.get_mut(&q.ppid) {
            *k = k.saturating_sub(q.own + q.kids);
        }
    }
    own_d
        .into_iter()
        .map(|(pid, o)| (pid, o + kids_d.get(&pid).copied().unwrap_or(0)))
        .collect()
}

/// Percent of one core for `ticks` over `elapsed_secs`.
pub fn ticks_to_pct(ticks: u64, clk_tck: u64, elapsed_secs: f64) -> f64 {
    if clk_tck == 0 || elapsed_secs <= 0.0 {
        return 0.0;
    }
    ticks as f64 / clk_tck as f64 / elapsed_secs * 100.0
}

// ── cgroup / network parsing ────────────────────────────────────────────

/// `usage_usec` from a cgroup v2 `cpu.stat`.
pub fn parse_cpu_usage_usec(s: &str) -> Option<u64> {
    s.lines()
        .find_map(|l| l.strip_prefix("usage_usec ").and_then(|v| v.trim().parse().ok()))
}

/// One field of a cgroup v2 `memory.stat`.
pub fn parse_memory_stat_field(s: &str, field: &str) -> Option<u64> {
    s.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        (it.next()? == field).then_some(())?;
        it.next()?.parse().ok()
    })
}

/// `memory.max`: a number, or `max` (unlimited → None).
pub fn parse_memory_max(s: &str) -> Option<u64> {
    let t = s.trim();
    if t == "max" {
        None
    } else {
        t.parse().ok()
    }
}

/// Received / transmitted bytes over every interface except `lo`.
pub fn parse_net_dev(s: &str) -> (u64, u64) {
    let mut rx = 0u64;
    let mut tx = 0u64;
    for line in s.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else { continue };
        if iface.trim() == "lo" {
            continue;
        }
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.len() >= 9 {
            rx += f[0].parse::<u64>().unwrap_or(0);
            tx += f[8].parse::<u64>().unwrap_or(0);
        }
    }
    (rx, tx)
}

// ── docker stats / compose ps parsing ───────────────────────────────────

/// One line of `docker stats --no-stream --format {{json .}}`.
#[derive(Debug, Clone, PartialEq)]
pub struct DockerStatsLine {
    pub id: String,
    pub name: String,
    pub cpu_pct: f64,
    pub mem_bytes: u64,
    pub mem_limit_bytes: u64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
}

/// "32.5MiB", "1.2GB", "512B", "0B" → bytes.
pub fn parse_size_bytes(s: &str) -> u64 {
    let s = s.trim();
    let split = s.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: f64 = num.parse().unwrap_or(0.0);
    let mult = match unit.trim() {
        "" | "B" => 1.0,
        "kB" | "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        "TB" => 1e12,
        "KiB" => 1024.0,
        "MiB" => 1024.0 * 1024.0,
        "GiB" => 1024.0 * 1024.0 * 1024.0,
        "TiB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => 0.0,
    };
    (n * mult) as u64
}

fn split_pair(s: &str) -> (u64, u64) {
    let mut it = s.split('/');
    let a = parse_size_bytes(it.next().unwrap_or(""));
    let b = parse_size_bytes(it.next().unwrap_or(""));
    (a, b)
}

pub fn parse_docker_stats_line(line: &str) -> Option<DockerStatsLine> {
    let v: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_owned();
    let id = s("ID");
    if id.is_empty() {
        return None;
    }
    let (mem, limit) = split_pair(&s("MemUsage"));
    let (rx, tx) = split_pair(&s("NetIO"));
    Some(DockerStatsLine {
        id,
        name: s("Name"),
        cpu_pct: s("CPUPerc").trim_end_matches('%').trim().parse().unwrap_or(0.0),
        mem_bytes: mem,
        mem_limit_bytes: limit,
        net_rx_bytes: rx,
        net_tx_bytes: tx,
    })
}

/// The service part of a Compose container name: `<project>-<service>-<n>`
/// (Compose v2) or `<project>_<service>_<n>` (v1) → `<service>`. Falls back
/// to the whole name when it does not start with the project.
pub fn compose_service(container_name: &str, project: &str) -> String {
    let name = container_name.trim_start_matches('/');
    let rest = name
        .strip_prefix(project)
        .and_then(|r| r.strip_prefix('-').or_else(|| r.strip_prefix('_')));
    let Some(rest) = rest.filter(|r| !r.is_empty()) else { return name.to_owned() };
    // Drop the trailing replica number.
    match rest.rsplit_once(['-', '_']) {
        Some((svc, n)) if !svc.is_empty() && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => svc.to_owned(),
        _ => rest.to_owned(),
    }
}

/// Workload name of a running container the database does not know, from
/// the helper's `docker-list` facts: `<domain>/<service>` for a Compose
/// project the panel deploys for a site (`projects`: project → domain),
/// `<project>/<service>` for any other Compose project, else the container's
/// own name.
pub fn listed_container_name(name: &str, compose_project: &str, projects: &HashMap<String, String>) -> String {
    let name = name.trim_start_matches('/');
    if compose_project.is_empty() {
        return name.chars().take(160).collect();
    }
    let service = compose_service(name, compose_project);
    let stack = projects.get(compose_project).map_or(compose_project, String::as_str);
    format!("{stack}/{service}").chars().take(160).collect()
}

// ── Collector state ─────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct ContainerInfo {
    account_id: Option<Uuid>,
    name: String,
}

#[derive(Default)]
struct ContainerPrev {
    usage_usec: u64,
    net: Option<(u64, u64)>,
}

struct Collector {
    clk_tck: u64,
    page_size: u64,
    prev_procs: HashMap<i32, ProcTicks>,
    prev_uptime: f64,
    prev_containers: HashMap<String, ContainerPrev>,
    prev_container_at: Option<Instant>,
    /// Names learned from compose ps / docker stats (id or short id → info).
    looked_up: HashMap<String, ContainerInfo>,
    last_lookup: Option<Instant>,
    /// docker-stats fallback (no cgroup v2): previous NetIO per id.
    prev_netio: HashMap<String, (u64, u64)>,
}

/// One process of the /proc pass.
struct ProcSample {
    ticks: ProcTicks,
    rss_pages: u64,
    owner: Owner,
}

/// One container's cgroup readings.
struct CgroupSample {
    id: String,
    usage_usec: u64,
    mem_bytes: u64,
    mem_limit: Option<u64>,
    net: Option<(u64, u64)>,
}

fn read(path: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// One pass over /proc (blocking; run on the blocking pool).
fn scan_procs(users: &HashMap<u32, String>) -> (f64, Vec<ProcSample>) {
    let uptime = read("/proc/uptime")
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
        .unwrap_or(0.0);
    let mut out = Vec::new();
    let Ok(dir) = std::fs::read_dir("/proc") else { return (uptime, out) };
    for entry in dir.flatten() {
        let fname = entry.file_name();
        let Some(pid) = fname.to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
        let base = entry.path();
        let Some(stat) = read(base.join("stat")).as_deref().and_then(parse_stat) else { continue };
        let uid = match std::fs::metadata(&base) {
            Ok(m) => m.uid(),
            Err(_) => continue,
        };
        let user = users.get(&uid).map(String::as_str).unwrap_or("");
        let cgroup = read(base.join("cgroup")).unwrap_or_default();
        // The command line only matters for accounts' apps and to tell the
        // PostgreSQL clusters and Postfix's `master` apart.
        let cmdline = if user.starts_with("usr_") || user == "postgres" || stat.comm == "master" {
            read(base.join("cmdline")).map(|s| s.replace('\0', " ").trim().to_owned()).unwrap_or_default()
        } else {
            String::new()
        };
        let owner = classify(user, &stat.comm, &cmdline, &cgroup);
        out.push(ProcSample {
            ticks: ProcTicks {
                pid,
                ppid: stat.ppid,
                starttime: stat.starttime,
                own: stat.utime + stat.stime,
                kids: stat.cutime + stat.cstime,
            },
            rss_pages: stat.rss_pages,
            owner,
        });
    }
    (uptime, out)
}

/// cgroup v2 directories of running containers.
fn container_cgroup_dirs() -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let slice = Path::new(CGROUP_ROOT).join("system.slice");
    if let Ok(dir) = std::fs::read_dir(&slice) {
        for e in dir.flatten() {
            let n = e.file_name();
            let Some(n) = n.to_str() else { continue };
            if let Some(id) = n.strip_prefix("docker-").and_then(|r| r.strip_suffix(".scope")) {
                if is_hex_id(id) {
                    out.push((id.to_owned(), e.path()));
                }
            }
        }
    }
    // cgroupfs driver
    if let Ok(dir) = std::fs::read_dir(Path::new(CGROUP_ROOT).join("docker")) {
        for e in dir.flatten() {
            let n = e.file_name();
            if let Some(id) = n.to_str() {
                if is_hex_id(id) && e.path().is_dir() {
                    out.push((id.to_owned(), e.path()));
                }
            }
        }
    }
    out
}

fn first_pid(dir: &Path) -> Option<i32> {
    let direct = read(dir.join("cgroup.procs")).and_then(|s| s.lines().next().and_then(|l| l.trim().parse().ok()));
    if direct.is_some() {
        return direct;
    }
    // A container running its own init may only have processes in child groups.
    std::fs::read_dir(dir).ok()?.flatten().filter(|e| e.path().is_dir()).find_map(|e| first_pid(&e.path()))
}

fn scan_cgroups() -> Vec<CgroupSample> {
    container_cgroup_dirs()
        .into_iter()
        .filter_map(|(id, dir)| {
            let usage_usec = read(dir.join("cpu.stat")).as_deref().and_then(parse_cpu_usage_usec)?;
            let current: u64 = read(dir.join("memory.current"))?.trim().parse().ok()?;
            // Same figure `docker stats` shows: usage minus inactive page cache.
            let inactive = read(dir.join("memory.stat"))
                .as_deref()
                .and_then(|s| parse_memory_stat_field(s, "inactive_file"))
                .unwrap_or(0);
            let mem_limit = read(dir.join("memory.max")).as_deref().and_then(parse_memory_max);
            let net = first_pid(&dir).and_then(|pid| read(format!("/proc/{pid}/net/dev"))).map(|s| parse_net_dev(&s));
            Some(CgroupSample { id, usage_usec, mem_bytes: current.saturating_sub(inactive), mem_limit, net })
        })
        .collect()
}

fn is_cgroup_v2() -> bool {
    Path::new(CGROUP_ROOT).join("cgroup.controllers").exists()
}

/// `amira_<name>_<first 8 hex of account id>` (services::docker).
fn docker_container_name(name: &str, account_id: Uuid) -> String {
    format!("amira_{name}_{}", &account_id.to_string()[..8])
}

async fn docker_stats(docker_name: &str) -> Option<DockerStatsLine> {
    let out = tokio::time::timeout(
        Duration::from_secs(20),
        crate::sudo::Sudo::new()
            .args(["-n", crate::services::docker::DOCKER_GUARD, "stats", "--no-stream", "--format", "{{json .}}", docker_name])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).lines().find_map(parse_docker_stats_line)
}

/// (id, name, compose project) of every running container, from the guard
/// helper's read-only `docker-list` (never the containers' environment).
async fn docker_list() -> Vec<(String, String, String)> {
    let run = crate::sudo::Sudo::new()
        .args(["-n", GUARD_HELPER, "docker-list"])
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(Duration::from_secs(60), run).await {
        Ok(Ok(out)) if out.status.success() => String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(amira_guard::containers::parse_line)
            .take(500)
            .map(|c| (c.id, c.name, c.compose_project))
            .collect(),
        _ => Vec::new(),
    }
}

#[derive(sqlx::FromRow)]
struct DbContainer {
    account_id: Uuid,
    name: String,
    container_id: Option<String>,
    status: Option<String>,
}

fn match_id<'a, T>(map: &'a HashMap<String, T>, full: &str) -> Option<&'a T> {
    map.get(full).or_else(|| map.iter().find(|(k, _)| k.len() >= 12 && full.starts_with(k.as_str())).map(|(_, v)| v))
}

impl Collector {
    fn new() -> Self {
        // SAFETY: sysconf only reads a configuration value.
        let (clk, page) = unsafe { (libc::sysconf(libc::_SC_CLK_TCK), libc::sysconf(libc::_SC_PAGESIZE)) };
        Collector {
            clk_tck: if clk > 0 { clk as u64 } else { 100 },
            page_size: if page > 0 { page as u64 } else { 4096 },
            prev_procs: HashMap::new(),
            prev_uptime: 0.0,
            prev_containers: HashMap::new(),
            prev_container_at: None,
            looked_up: HashMap::new(),
            last_lookup: None,
            prev_netio: HashMap::new(),
        }
    }

    /// Take one sample; `None` on the first call (no CPU baseline yet).
    async fn sample(&mut self, db: &PgPool) -> Result<Option<HashMap<WorkloadKey, Usage>>, BoxErr> {
        let accounts: HashMap<String, Uuid> =
            sqlx::query_as::<_, (String, Uuid)>("SELECT system_username, id FROM accounts WHERE system_username IS NOT NULL")
                .fetch_all(db)
                .await?
                .into_iter()
                .collect();
        let users = parse_passwd(&tokio::fs::read_to_string("/etc/passwd").await.unwrap_or_default());

        let v2 = is_cgroup_v2();
        let ((uptime, procs), cgroups) = tokio::task::spawn_blocking(move || {
            let p = scan_procs(&users);
            let c = if v2 { scan_cgroups() } else { Vec::new() };
            (p, c)
        })
        .await?;
        let now = Instant::now();

        let mut out: HashMap<WorkloadKey, Usage> = HashMap::new();

        // Processes.
        let first = self.prev_uptime <= 0.0;
        let elapsed = uptime - self.prev_uptime;
        let prev_uptime_ticks = (self.prev_uptime * self.clk_tck as f64) as u64;
        let cur: Vec<ProcTicks> = procs.iter().map(|p| p.ticks).collect();
        let deltas = cpu_deltas(&self.prev_procs, prev_uptime_ticks, &cur);
        for p in &procs {
            let key = match &p.owner {
                Owner::Container => continue,
                Owner::Account { user, kind, app } => match accounts.get(user) {
                    Some(id) => WorkloadKey {
                        kind: *kind,
                        account_id: Some(*id),
                        name: app.clone().unwrap_or_else(|| kind.default_name().to_owned()),
                    },
                    None => WorkloadKey { kind: Kind::System, account_id: None, name: "Other system".to_owned() },
                },
                Owner::Service { kind, name } => WorkloadKey { kind: *kind, account_id: None, name: (*name).to_owned() },
            };
            let u = out.entry(key).or_default();
            u.cpu_pct += ticks_to_pct(deltas.get(&p.ticks.pid).copied().unwrap_or(0), self.clk_tck, elapsed);
            u.mem_bytes += p.rss_pages * self.page_size;
        }
        self.prev_procs = cur.into_iter().map(|t| (t.pid, t)).collect();
        self.prev_uptime = uptime;

        // Containers.
        let containers: Vec<DbContainer> = sqlx::query_as(
            "SELECT account_id, name, container_id, status FROM docker_containers \
             WHERE COALESCE(status, 'created') != 'deleted'",
        )
        .fetch_all(db)
        .await?;
        if v2 {
            self.containers_from_cgroups(db, &containers, cgroups, now, &mut out).await?;
        } else {
            self.containers_from_docker_stats(&containers, now, &mut out).await;
        }

        if first {
            return Ok(None);
        }
        Ok(Some(out))
    }

    async fn containers_from_cgroups(
        &mut self,
        db: &PgPool,
        containers: &[DbContainer],
        cgroups: Vec<CgroupSample>,
        now: Instant,
        out: &mut HashMap<WorkloadKey, Usage>,
    ) -> Result<(), BoxErr> {
        let mut known: HashMap<String, ContainerInfo> = HashMap::new();
        for c in containers {
            if let Some(cid) = c.container_id.as_deref().filter(|s| is_hex_id(s)) {
                known.insert(cid.to_owned(), ContainerInfo { account_id: Some(c.account_id), name: c.name.clone() });
            }
        }
        let unknown = cgroups
            .iter()
            .any(|g| match_id(&known, &g.id).is_none() && match_id(&self.looked_up, &g.id).is_none());
        if unknown && self.last_lookup.is_none_or(|t| t.elapsed() >= NAME_LOOKUP_EVERY) {
            self.last_lookup = Some(Instant::now());
            self.lookup_names(db, containers, &cgroups, &known).await;
        }

        let elapsed_usec = self.prev_container_at.map(|t| now.duration_since(t).as_micros() as f64);
        let mut next_prev = HashMap::with_capacity(cgroups.len());
        for g in cgroups {
            let info = match_id(&known, &g.id).or_else(|| match_id(&self.looked_up, &g.id)).cloned().unwrap_or(ContainerInfo {
                account_id: None,
                name: format!("container {}", &g.id[..12.min(g.id.len())]),
            });
            let mut u = Usage { mem_bytes: g.mem_bytes, mem_limit_bytes: g.mem_limit, ..Default::default() };
            if let (Some(p), Some(el)) = (self.prev_containers.get(&g.id), elapsed_usec) {
                if el > 0.0 {
                    u.cpu_pct = g.usage_usec.saturating_sub(p.usage_usec) as f64 / el * 100.0;
                    if let (Some((rx, tx)), Some((prx, ptx))) = (g.net, p.net) {
                        u.net_rx_bps = Some(rx.saturating_sub(prx) as f64 / (el / 1e6));
                        u.net_tx_bps = Some(tx.saturating_sub(ptx) as f64 / (el / 1e6));
                    }
                }
            }
            next_prev.insert(g.id.clone(), ContainerPrev { usage_usec: g.usage_usec, net: g.net });
            let key = WorkloadKey { kind: Kind::Docker, account_id: info.account_id, name: info.name };
            merge(out, key, u);
        }
        self.prev_containers = next_prev;
        self.prev_container_at = Some(now);
        Ok(())
    }

    /// Name container ids the database does not know: Compose services and
    /// other containers via the guard helper's `docker-list`, Docker-page
    /// containers whose stored id is stale via `docker stats <amira_name>`.
    async fn lookup_names(
        &mut self,
        db: &PgPool,
        containers: &[DbContainer],
        cgroups: &[CgroupSample],
        known: &HashMap<String, ContainerInfo>,
    ) {
        self.looked_up.clear();
        // Solo keeps no stack table: the panel names a site's Compose project
        // after its user and domain (mcp::tools::deploy::compose_project_name).
        let sites: Vec<(Uuid, String, String)> = sqlx::query_as(
            "SELECT a.id, a.system_username::text, d.domain::text FROM domains d \
             JOIN accounts a ON a.id = d.account_id WHERE a.system_username IS NOT NULL",
        )
        .fetch_all(db)
        .await
        .unwrap_or_default();
        let mut projects: HashMap<String, String> = HashMap::with_capacity(sites.len());
        let mut project_owner: HashMap<String, Uuid> = HashMap::with_capacity(sites.len());
        for (account_id, user, domain) in sites {
            let project = crate::mcp::tools::deploy::compose_project_name(&user, &domain);
            project_owner.insert(project.clone(), account_id);
            projects.insert(project, domain);
        }
        // The names the stacks' rows record win (a name made collision-free).
        let rows: Vec<(String, String, Uuid)> = sqlx::query_as("SELECT project_name, domain, account_id FROM compose_stacks").fetch_all(db).await.unwrap_or_default();
        for (project, domain, account_id) in rows {
            project_owner.insert(project.clone(), account_id);
            projects.insert(project, domain);
        }
        let panel_names: HashMap<String, (Uuid, String)> = containers
            .iter()
            .map(|c| (docker_container_name(&c.name, c.account_id), (c.account_id, c.name.clone())))
            .collect();
        for (id, name, project) in docker_list().await {
            if match_id(known, &id).is_some() {
                continue;
            }
            let info = if let Some((account_id, app)) = panel_names.get(name.trim_start_matches('/')) {
                // A Docker-page app whose stored id is stale.
                ContainerInfo { account_id: Some(*account_id), name: app.clone() }
            } else {
                ContainerInfo {
                    account_id: project_owner.get(&project).copied(),
                    name: listed_container_name(&name, &project, &projects),
                }
            };
            self.looked_up.insert(id, info);
        }
        let still_unknown = cgroups
            .iter()
            .any(|g| match_id(known, &g.id).is_none() && match_id(&self.looked_up, &g.id).is_none());
        if !still_unknown {
            return;
        }
        let ids: Vec<&str> = cgroups.iter().map(|g| g.id.as_str()).collect();
        for c in containers.iter().filter(|c| c.status.as_deref() == Some("running")) {
            let matched = c.container_id.as_deref().is_some_and(|cid| ids.contains(&cid))
                || self.looked_up.values().any(|i| i.account_id == Some(c.account_id) && i.name == c.name);
            if matched {
                continue;
            }
            if let Some(line) = docker_stats(&docker_container_name(&c.name, c.account_id)).await {
                self.looked_up.insert(line.id, ContainerInfo { account_id: Some(c.account_id), name: c.name.clone() });
            }
        }
    }

    /// No cgroup v2: one `docker stats` per running Docker-page container.
    async fn containers_from_docker_stats(&mut self, containers: &[DbContainer], now: Instant, out: &mut HashMap<WorkloadKey, Usage>) {
        let elapsed = self.prev_container_at.map(|t| now.duration_since(t).as_secs_f64());
        let mut next = HashMap::new();
        for c in containers.iter().filter(|c| c.status.as_deref() == Some("running")) {
            let Some(s) = docker_stats(&docker_container_name(&c.name, c.account_id)).await else { continue };
            let mut u = Usage {
                cpu_pct: s.cpu_pct,
                mem_bytes: s.mem_bytes,
                mem_limit_bytes: (s.mem_limit_bytes > 0).then_some(s.mem_limit_bytes),
                ..Default::default()
            };
            if let (Some(&(prx, ptx)), Some(el)) = (self.prev_netio.get(&s.id), elapsed) {
                if el > 0.0 {
                    u.net_rx_bps = Some(s.net_rx_bytes.saturating_sub(prx) as f64 / el);
                    u.net_tx_bps = Some(s.net_tx_bytes.saturating_sub(ptx) as f64 / el);
                }
            }
            next.insert(s.id.clone(), (s.net_rx_bytes, s.net_tx_bytes));
            merge(out, WorkloadKey { kind: Kind::Docker, account_id: Some(c.account_id), name: c.name.clone() }, u);
        }
        self.prev_netio = next;
        self.prev_container_at = Some(now);
    }
}

fn merge(out: &mut HashMap<WorkloadKey, Usage>, key: WorkloadKey, u: Usage) {
    let e = out.entry(key).or_default();
    e.cpu_pct += u.cpu_pct;
    e.mem_bytes += u.mem_bytes;
    e.mem_limit_bytes = match (e.mem_limit_bytes, u.mem_limit_bytes) {
        (Some(a), Some(b)) => Some(a + b),
        (a, b) => a.or(b),
    };
    let add = |a: Option<f64>, b: Option<f64>| match (a, b) {
        (Some(x), Some(y)) => Some(x + y),
        (x, y) => x.or(y),
    };
    e.net_rx_bps = add(e.net_rx_bps, u.net_rx_bps);
    e.net_tx_bps = add(e.net_tx_bps, u.net_tx_bps);
}

// ── Storage ─────────────────────────────────────────────────────────────

async fn store(db: &PgPool, at: DateTime<Utc>, rows: &HashMap<WorkloadKey, Usage>) -> Result<usize, BoxErr> {
    let mut kinds = Vec::with_capacity(rows.len());
    let mut accounts: Vec<Option<Uuid>> = Vec::with_capacity(rows.len());
    let mut names = Vec::with_capacity(rows.len());
    let mut cpus: Vec<f32> = Vec::with_capacity(rows.len());
    let mut mems: Vec<i64> = Vec::with_capacity(rows.len());
    let mut limits: Vec<Option<i64>> = Vec::with_capacity(rows.len());
    let mut rxs: Vec<Option<f64>> = Vec::with_capacity(rows.len());
    let mut txs: Vec<Option<f64>> = Vec::with_capacity(rows.len());
    for (k, u) in rows {
        // Skip idle, empty rows (kernel-thread-only groups and the like).
        if u.mem_bytes == 0 && u.cpu_pct < 0.01 && k.kind != Kind::Docker {
            continue;
        }
        kinds.push(k.kind.as_str());
        accounts.push(k.account_id);
        names.push(k.name.chars().take(160).collect::<String>());
        cpus.push(u.cpu_pct.max(0.0) as f32);
        mems.push(i64::try_from(u.mem_bytes).unwrap_or(i64::MAX));
        limits.push(u.mem_limit_bytes.and_then(|l| i64::try_from(l).ok()));
        rxs.push(u.net_rx_bps);
        txs.push(u.net_tx_bps);
    }
    if kinds.is_empty() {
        return Ok(0);
    }
    let n = kinds.len();
    sqlx::query(
        "INSERT INTO workload_metrics \
             (recorded_at, resolution, kind, account_id, name, cpu_pct, mem_bytes, mem_limit_bytes, \
              net_rx_bps, net_tx_bps, cpu_peak_pct, mem_peak_bytes) \
         SELECT $1, 60, k, a, n, c, m, l, rx, tx, c, m \
         FROM UNNEST($2::text[], $3::uuid[], $4::text[], $5::real[], $6::bigint[], $7::bigint[], \
                     $8::float8[], $9::float8[]) AS t(k, a, n, c, m, l, rx, tx) \
         ON CONFLICT DO NOTHING",
    )
    .bind(at)
    .bind(&kinds)
    .bind(&accounts)
    .bind(&names)
    .bind(&cpus)
    .bind(&mems)
    .bind(&limits)
    .bind(&rxs)
    .bind(&txs)
    .execute(db)
    .await?;
    Ok(n)
}

/// Roll complete hours since `since` up into hourly rows, then prune.
///
/// An hourly row is the workload's average over the whole hour: sums are
/// divided by the number of samples the hour has (not by the samples the
/// workload appears in), so a container that ran ten minutes at 100 % is
/// ~17 % for that hour and the stacked totals stay true.
async fn rollup_and_prune(db: &PgPool, since: DateTime<Utc>) -> Result<(), BoxErr> {
    let rolled = sqlx::query(
        "WITH hours AS ( \
             SELECT date_trunc('hour', recorded_at) AS h, COUNT(DISTINCT recorded_at)::float8 AS n \
             FROM workload_metrics \
             WHERE resolution = 60 AND recorded_at >= $1 AND recorded_at < date_trunc('hour', NOW()) \
             GROUP BY 1) \
         INSERT INTO workload_metrics \
             (recorded_at, resolution, kind, account_id, name, cpu_pct, mem_bytes, mem_limit_bytes, \
              net_rx_bps, net_tx_bps, cpu_peak_pct, mem_peak_bytes) \
         SELECT hours.h, 3600, m.kind, m.account_id, m.name, \
                (SUM(m.cpu_pct) / hours.n)::real, (SUM(m.mem_bytes) / hours.n)::bigint, MAX(m.mem_limit_bytes), \
                SUM(m.net_rx_bps) / hours.n, SUM(m.net_tx_bps) / hours.n, \
                MAX(m.cpu_peak_pct), MAX(m.mem_peak_bytes) \
         FROM workload_metrics m JOIN hours ON hours.h = date_trunc('hour', m.recorded_at) \
         WHERE m.resolution = 60 AND m.recorded_at >= $1 AND m.recorded_at < date_trunc('hour', NOW()) \
         GROUP BY hours.h, hours.n, m.kind, m.account_id, m.name \
         ON CONFLICT DO NOTHING",
    )
    .bind(since)
    .execute(db)
    .await?;
    let minute = sqlx::query("DELETE FROM workload_metrics WHERE resolution = 60 AND recorded_at < NOW() - INTERVAL '48 hours'")
        .execute(db)
        .await?;
    let hourly = sqlx::query("DELETE FROM workload_metrics WHERE resolution = 3600 AND recorded_at < NOW() - INTERVAL '30 days'")
        .execute(db)
        .await?;
    tracing::debug!(
        rolled = rolled.rows_affected(),
        pruned_minute = minute.rows_affected(),
        pruned_hourly = hourly.rows_affected(),
        "Workload metrics rollup"
    );
    Ok(())
}

// ── Loop ────────────────────────────────────────────────────────────────

/// Main loop — runs forever.
pub async fn run(db: PgPool, interval_secs: u64) {
    let interval = Duration::from_secs(interval_secs.max(10));
    tracing::info!(interval_secs = interval.as_secs(), "Workload collector started");
    let mut collector = Collector::new();
    let mut last_rollup_hour: Option<DateTime<Utc>> = None;
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let at = Utc::now().with_nanosecond(0).unwrap_or_else(Utc::now);
        match collector.sample(&db).await {
            Ok(Some(rows)) => match store(&db, at, &rows).await {
                Ok(n) => tracing::debug!(rows = n, "Workload metrics recorded"),
                Err(e) => tracing::error!(error = %e, "Storing workload metrics failed"),
            },
            Ok(None) => {}
            Err(e) => tracing::error!(error = %e, "Workload sampling failed"),
        }
        let hour = at.with_minute(0).and_then(|t| t.with_second(0)).unwrap_or(at);
        if last_rollup_hour != Some(hour) {
            // After a (re)start, catch up on everything still kept as minutes.
            let since = match last_rollup_hour {
                None => at - chrono::Duration::hours(48),
                Some(_) => hour - chrono::Duration::hours(3),
            };
            match rollup_and_prune(&db, since).await {
                Ok(()) => last_rollup_hour = Some(hour),
                Err(e) => tracing::error!(error = %e, "Workload metrics rollup failed"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_parses_comm_with_spaces_and_parens() {
        let s = "1234 (PM2 v6.0.14: God) S 1 1234 1234 0 -1 4194560 100 0 0 0 250 50 7 3 20 0 11 0 9876 1000000 512 18446744073709551615";
        let p = parse_stat(s).unwrap();
        assert_eq!(p.comm, "PM2 v6.0.14: God");
        assert_eq!(p.ppid, 1);
        assert_eq!((p.utime, p.stime, p.cutime, p.cstime), (250, 50, 7, 3));
        assert_eq!(p.starttime, 9876);
        assert_eq!(p.rss_pages, 512);

        let tricky = "77 (a) b (c)) R 2 0 0 0 -1 0 0 0 0 0 1 2 3 4 20 0 1 0 55 0 0 0";
        let p = parse_stat(tricky).unwrap();
        assert_eq!(p.comm, "a) b (c)");
        assert_eq!(p.starttime, 55);
        assert!(parse_stat("12 (x) S 1 2 3").is_none());
        assert!(parse_stat("garbage").is_none());
    }

    #[test]
    fn real_kernel_stat_line() {
        let s = "1 (systemd) S 0 1 1 0 -1 4194560 1630391931 28822837561 114 8498820 1359785 3312372 174288435 70852791 20 0 1 0 151 23400448 3392 18446744073709551615 1 1 0 0 0 0 671173123 4096 1260 0 0 0 17 11 0 0 0 0 0 0 0 0 0 0 0 0 0";
        let p = parse_stat(s).unwrap();
        assert_eq!(p.utime, 1359785);
        assert_eq!(p.stime, 3312372);
        assert_eq!(p.starttime, 151);
        assert_eq!(p.rss_pages, 3392);
    }

    #[test]
    fn passwd_maps_uids() {
        let m = parse_passwd("root:x:0:0:root:/root:/bin/bash\nusr_shop:x:1005:1005::/home/usr_shop:/bin/bash\nbroken\n");
        assert_eq!(m.get(&0).map(String::as_str), Some("root"));
        assert_eq!(m.get(&1005).map(String::as_str), Some("usr_shop"));
        assert_eq!(m.len(), 2);
    }

    const ID: &str = "4f3c2b1a0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a";

    #[test]
    fn container_ids_from_cgroups() {
        assert_eq!(container_id_from_cgroup(&format!("0::/system.slice/docker-{ID}.scope")), Some(ID));
        assert_eq!(container_id_from_cgroup(&format!("0::/docker/{ID}")), Some(ID));
        assert_eq!(container_id_from_cgroup(&format!("12:memory:/docker/{ID}\n0::/")), Some(ID));
        assert_eq!(
            container_id_from_cgroup(&format!("0::/system.slice/docker-{ID}.scope/init.scope")),
            Some(ID)
        );
        // The engine itself is not "inside a container".
        assert_eq!(container_id_from_cgroup("0::/system.slice/docker.service"), None);
        assert_eq!(container_id_from_cgroup("0::/system.slice/containerd.service"), None);
        assert_eq!(container_id_from_cgroup("0::/system.slice/lshttpd.service"), None);
    }

    #[test]
    fn units_from_cgroups() {
        assert_eq!(unit_from_cgroup("0::/system.slice/lshttpd.service"), Some("lshttpd.service"));
        assert_eq!(
            unit_from_cgroup("0::/system.slice/system-postgresql.slice/postgresql@16-userdata.service"),
            Some("postgresql@16-userdata.service")
        );
        assert_eq!(unit_from_cgroup("0::/user.slice/user-1000.slice/session-3.scope"), Some("session-3.scope"));
        assert_eq!(unit_from_cgroup("0::/"), None);
    }

    #[test]
    fn runtimes_are_recognised() {
        assert_eq!(runtime_kind("lsphp", "lsphp"), Kind::Php);
        assert_eq!(runtime_kind("php8.3", "/usr/bin/php8.3"), Kind::Php);
        assert_eq!(runtime_kind("php-fpm8.3", ""), Kind::Php);
        assert_eq!(runtime_kind("node", "/home/usr_a/.nvm/versions/node/v22/bin/node"), Kind::Node);
        assert_eq!(runtime_kind("PM2 v6.0.14: Go", "PM2"), Kind::Node);
        assert_eq!(runtime_kind("MainThread", "/usr/bin/node"), Kind::Node);
        assert_eq!(runtime_kind("python3", "/usr/bin/python3"), Kind::Python);
        assert_eq!(runtime_kind("gunicorn", "/home/usr_a/venv/bin/python3"), Kind::Python);
        assert_eq!(runtime_kind("uvicorn", ""), Kind::Python);
        assert_eq!(runtime_kind("bash", "-bash"), Kind::AccountOther);
        assert_eq!(runtime_kind("code-server", ""), Kind::AccountOther);
    }

    #[test]
    fn apps_are_named() {
        assert_eq!(app_name("usr_a", "", Some("amira-app-usr_a-api.service")).as_deref(), Some("api"));
        assert_eq!(
            app_name("usr_a", "node /home/usr_a/apps/shop-front/server.js", Some("pm2-usr_a.service")).as_deref(),
            Some("shop-front")
        );
        assert_eq!(
            app_name("usr_amiratest", "node /home/usr_amiratest/public_html/gas.example.la/build/index.js", None).as_deref(),
            Some("gas.example.la")
        );
        // Another user's path is not this user's app.
        assert_eq!(app_name("usr_a", "node /home/usr_b/apps/x/y.js", None), None);
        assert_eq!(app_name("usr_a", "python3 manage.py runserver", None), None);
    }

    #[test]
    fn processes_are_classified() {
        let docker = format!("0::/system.slice/docker-{ID}.scope");
        assert_eq!(classify("usr_a", "node", "node /app/index.js", &docker), Owner::Container);
        assert_eq!(classify("root", "nginx", "nginx", &docker), Owner::Container);
        // PHP-FPM pool workers run as the owner.
        assert_eq!(
            classify("usr_admin", "php-fpm8.3", "php-fpm: pool usr_admin", "0::/system.slice/php8.3-fpm.service"),
            Owner::Account { user: "usr_admin".into(), kind: Kind::Php, app: None }
        );
        assert_eq!(
            classify("usr_a", "node", "node /home/usr_a/apps/api/index.js", "0::/system.slice/pm2-usr_a.service"),
            Owner::Account { user: "usr_a".into(), kind: Kind::Node, app: Some("api".into()) }
        );
        // A binary app in its own unit is named after the app.
        assert_eq!(
            classify("usr_admin", "gateway", "/home/usr_admin/apps/gateway/gateway", "0::/system.slice/amira-app-usr_admin-gateway.service"),
            Owner::Account { user: "usr_admin".into(), kind: Kind::AccountOther, app: Some("gateway".into()) }
        );
        assert_eq!(
            classify("usr_admin", "bash", "-bash", "0::/user.slice/user-1001.slice/session-4.scope"),
            Owner::Account { user: "usr_admin".into(), kind: Kind::AccountOther, app: None }
        );
        let svc = |u: &str, c: &str, cmd: &str, cg: &str| match classify(u, c, cmd, cg) {
            Owner::Service { kind, name } => (kind, name),
            other => panic!("not a service: {other:?}"),
        };
        assert_eq!(svc("root", "nginx", "", "0::/system.slice/nginx.service"), (Kind::Web, "Nginx"));
        assert_eq!(svc("www-data", "nginx", "", "0::/system.slice/nginx.service"), (Kind::Web, "Nginx"));
        assert_eq!(svc("root", "php-fpm8.3", "php-fpm: master process", "0::/system.slice/php8.3-fpm.service"), (Kind::Web, "PHP-FPM"));
        assert_eq!(svc("mysql", "mysqld", "", "0::/system.slice/mysql.service"), (Kind::Database, "MySQL"));
        assert_eq!(
            svc("postgres", "postgres", "postgres: 16/userdata: checkpointer", "0::/system.slice/system-postgresql.slice/postgresql@16-userdata.service"),
            (Kind::Database, "PostgreSQL (sites)")
        );
        assert_eq!(
            svc("postgres", "postgres", "postgres: 16/main: walwriter", "0::/system.slice/system-postgresql.slice/postgresql@16-main.service"),
            (Kind::Database, "PostgreSQL (panel)")
        );
        assert_eq!(svc("redis", "redis-server", "", ""), (Kind::Database, "Redis"));
        assert_eq!(svc("root", "master", "/usr/lib/postfix/sbin/master -w", "0::/system.slice/system-postfix.slice/postfix@-.service"), (Kind::Mail, "Postfix"));
        assert_eq!(svc("postfix", "qmgr", "", ""), (Kind::Mail, "Postfix"));
        assert_eq!(svc("root", "config", "", "0::/system.slice/dovecot.service"), (Kind::Mail, "Dovecot"));
        assert_eq!(svc("vmail", "imap", "", ""), (Kind::Mail, "Dovecot"));
        assert_eq!(svc("_rspamd", "rspamd", "", ""), (Kind::Mail, "Rspamd"));
        assert_eq!(svc("clamav", "clamd", "", ""), (Kind::Mail, "ClamAV"));
        assert_eq!(svc("amira", "amira-solo", "", "0::/system.slice/amira-solo.service"), (Kind::Panel, "Amira panel"));
        assert_eq!(svc("amira-guard", "amira-solo", "", "0::/system.slice/amira-solo-guard-worker.service"), (Kind::Panel, "Amira panel"));
        // Root helpers the panel runs (backups, sudo) count as the panel.
        assert_eq!(svc("root", "tar", "", "0::/system.slice/amira-solo.service"), (Kind::Panel, "Amira panel"));
        assert_eq!(svc("root", "dockerd", "", "0::/system.slice/docker.service"), (Kind::System, "Docker engine"));
        assert_eq!(svc("root", "containerd-shim", "", "0::/system.slice/containerd.service"), (Kind::System, "Docker engine"));
        assert_eq!(svc("root", "sshd", "", "0::/system.slice/ssh.service"), (Kind::System, "Other system"));
        assert_eq!(svc("root", "kworker/0:1", "", "0::/"), (Kind::System, "Other system"));
    }

    fn t(pid: i32, ppid: i32, start: u64, own: u64, kids: u64) -> ProcTicks {
        ProcTicks { pid, ppid, starttime: start, own, kids }
    }

    #[test]
    fn cpu_deltas_steady_new_and_first_sample() {
        // First sample: nothing to compare with.
        let d = cpu_deltas(&HashMap::new(), 0, &[t(10, 1, 100, 500, 0)]);
        assert_eq!(d[&10], 0);

        let prev: HashMap<i32, ProcTicks> = [t(10, 1, 100, 500, 0)].into_iter().map(|p| (p.pid, p)).collect();
        // prev sample was at uptime tick 6000.
        let d = cpu_deltas(&prev, 6000, &[t(10, 1, 100, 800, 0), t(11, 10, 6500, 40, 0), t(12, 1, 3000, 999, 0)]);
        assert_eq!(d[&10], 300, "steady process: own delta");
        assert_eq!(d[&11], 40, "born in the window: all of it");
        assert_eq!(d[&12], 0, "older but unseen: no baseline");
    }

    #[test]
    fn cpu_deltas_pid_reuse_is_a_new_process() {
        let prev: HashMap<i32, ProcTicks> = [t(10, 1, 100, 500, 0)].into_iter().map(|p| (p.pid, p)).collect();
        let d = cpu_deltas(&prev, 6000, &[t(10, 1, 6100, 30, 0)]);
        assert_eq!(d[&10], 30);
    }

    #[test]
    fn cpu_deltas_reaped_children_are_not_counted_twice() {
        // Parent 10 had child 20 (own 100 at the last sample). Child ran 50
        // more ticks and exited; the parent reaped it (kids += 150) and also
        // reaped a short-lived child of 30 ticks never seen by the collector.
        let prev: HashMap<i32, ProcTicks> =
            [t(10, 1, 100, 1000, 0), t(20, 10, 200, 100, 0)].into_iter().map(|p| (p.pid, p)).collect();
        let d = cpu_deltas(&prev, 6000, &[t(10, 1, 100, 1010, 180)]);
        // own 10 + kids (180 - 100 already counted) = 90 = 10 + 50 + 30.
        assert_eq!(d[&10], 90);
        assert_eq!(d.len(), 1);
    }

    #[test]
    fn cpu_deltas_never_go_negative() {
        // Child was reparented (not reaped by its old parent): subtracting
        // its ticks must clamp at zero.
        let prev: HashMap<i32, ProcTicks> =
            [t(10, 1, 100, 1000, 0), t(20, 10, 200, 500, 0)].into_iter().map(|p| (p.pid, p)).collect();
        let d = cpu_deltas(&prev, 6000, &[t(10, 1, 100, 1005, 0)]);
        assert_eq!(d[&10], 5);
    }

    #[test]
    fn ticks_become_percent_of_one_core() {
        assert!((ticks_to_pct(6000, 100, 60.0) - 100.0).abs() < 1e-9);
        assert!((ticks_to_pct(12000, 100, 60.0) - 200.0).abs() < 1e-9);
        assert!((ticks_to_pct(300, 100, 60.0) - 5.0).abs() < 1e-9);
        assert_eq!(ticks_to_pct(10, 100, 0.0), 0.0);
    }

    #[test]
    fn cgroup_files_parse() {
        let cpu = "usage_usec 2893362507\nuser_usec 2202224627\nsystem_usec 691137879\n";
        assert_eq!(parse_cpu_usage_usec(cpu), Some(2893362507));
        let mem = "anon 1000\nfile 5000\ninactive_file 3000\nactive_file 2000\n";
        assert_eq!(parse_memory_stat_field(mem, "inactive_file"), Some(3000));
        assert_eq!(parse_memory_stat_field(mem, "file"), Some(5000));
        assert_eq!(parse_memory_stat_field(mem, "missing"), None);
        assert_eq!(parse_memory_max("max\n"), None);
        assert_eq!(parse_memory_max("268435456\n"), Some(268435456));
    }

    #[test]
    fn net_dev_skips_loopback() {
        let s = "Inter-|   Receive                                                |  Transmit\n \
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    \
lo: 95620254503 265251420    0    0    0     0          0         0 95620254503 265251420    0    0    0     0       0          0\n  \
eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n  \
eth1:500 5 0 0 0 0 0 0 700 7 0 0 0 0 0 0\n";
        assert_eq!(parse_net_dev(s), (1500, 2700));
    }

    #[test]
    fn docker_stats_json_parses() {
        let line = r#"{"BlockIO":"0B / 0B","CPUPerc":"12.50%","Container":"amira_web_1a2b3c4d","ID":"4f3c2b1a0d9e","MemPerc":"12.70%","MemUsage":"32.5MiB / 256MiB","Name":"amira_web_1a2b3c4d","NetIO":"1.5kB / 2.3MB","PIDs":"3"}"#;
        let s = parse_docker_stats_line(line).unwrap();
        assert_eq!(s.id, "4f3c2b1a0d9e");
        assert_eq!(s.name, "amira_web_1a2b3c4d");
        assert!((s.cpu_pct - 12.5).abs() < 1e-9);
        assert_eq!(s.mem_bytes, (32.5 * 1024.0 * 1024.0) as u64);
        assert_eq!(s.mem_limit_bytes, 256 * 1024 * 1024);
        assert_eq!(s.net_rx_bytes, 1500);
        assert_eq!(s.net_tx_bytes, 2_300_000);
        assert!(parse_docker_stats_line("not json").is_none());
        assert!(parse_docker_stats_line("{}").is_none());
    }

    #[test]
    fn sizes_parse() {
        assert_eq!(parse_size_bytes("0B"), 0);
        assert_eq!(parse_size_bytes("512B"), 512);
        assert_eq!(parse_size_bytes(" 1.5GiB "), (1.5 * 1024.0 * 1024.0 * 1024.0) as u64);
        assert_eq!(parse_size_bytes("2kB"), 2000);
        assert_eq!(parse_size_bytes("??"), 0);
    }

    #[test]
    fn compose_services_are_named() {
        let project = "amira_usr_admin_example-apps-com";
        assert_eq!(compose_service("amira_usr_admin_example-apps-com-api-1", project), "api");
        assert_eq!(compose_service("/amira_usr_admin_example-apps-com-web-worker-12", project), "web-worker");
        assert_eq!(compose_service("amira_usr_admin_example-apps-com_db_1", project), "db");
        // container_name: set in the compose file — keep it whole.
        assert_eq!(compose_service("redis-cache", project), "redis-cache");
        assert_eq!(compose_service("amira_usr_admin_example-apps-com-livekit", project), "livekit");

        let projects: HashMap<String, String> = [(project.to_owned(), "example-apps.com".to_owned())].into_iter().collect();
        assert_eq!(listed_container_name("/amira_usr_admin_example-apps-com-api-1", project, &projects), "example-apps.com/api");
        assert_eq!(listed_container_name("other-stack-web-1", "other-stack", &projects), "other-stack/web");
        assert_eq!(listed_container_name("/portainer", "", &projects), "portainer");
        assert!(listed_container_name(&"x".repeat(400), "", &projects).len() <= 160);
    }

    #[test]
    fn helper_docker_list_lines_parse() {
        let line = format!(
            r#"{{"id":"{ID}","name":"/amira_usr_admin_example-apps-com-api-1","image":"ghcr.io/x/api:latest","compose_project":"amira_usr_admin_example-apps-com","panel_named":true}}"#
        );
        let c = amira_guard::containers::parse_line(&line).unwrap();
        assert_eq!(c.id, ID);
        assert_eq!(c.name, "amira_usr_admin_example-apps-com-api-1");
        assert_eq!(c.compose_project, "amira_usr_admin_example-apps-com");
    }

    #[test]
    fn panel_container_names() {
        let id = Uuid::parse_str("1a2b3c4d-0000-4000-8000-000000000000").unwrap();
        assert_eq!(docker_container_name("example-api", id), "amira_example-api_1a2b3c4d");
    }

    #[test]
    fn short_ids_match_full_ids() {
        let mut m = HashMap::new();
        m.insert("4f3c2b1a0d9e".to_owned(), 1);
        assert_eq!(match_id(&m, ID), Some(&1));
        assert_eq!(match_id(&m, "ffffffffffffffff"), None);
    }

    /// Live smoke test on the box it runs on (`cargo test -- --ignored
    /// live_scan --nocapture`): two /proc passes a second apart, grouped.
    #[test]
    #[ignore]
    fn live_scan() {
        let users = parse_passwd(&std::fs::read_to_string("/etc/passwd").unwrap());
        let (up1, a) = scan_procs(&users);
        std::thread::sleep(Duration::from_secs(1));
        let (up2, b) = scan_procs(&users);
        let prev: HashMap<i32, ProcTicks> = a.iter().map(|p| (p.ticks.pid, p.ticks)).collect();
        let cur: Vec<ProcTicks> = b.iter().map(|p| p.ticks).collect();
        let d = cpu_deltas(&prev, (up1 * 100.0) as u64, &cur);
        let mut groups: HashMap<String, (f64, u64, usize)> = HashMap::new();
        for p in &b {
            let k = format!("{:?}", p.owner);
            let e = groups.entry(k).or_default();
            e.0 += ticks_to_pct(d.get(&p.ticks.pid).copied().unwrap_or(0), 100, up2 - up1);
            e.1 += p.rss_pages * 4096;
            e.2 += 1;
        }
        let mut v: Vec<_> = groups.into_iter().collect();
        v.sort_by(|x, y| y.1 .1.cmp(&x.1 .1));
        for (k, (cpu, mem, n)) in v {
            println!("{cpu:7.1}% {:>8} MB {n:4}  {k}", mem / 1_048_576);
        }
        for g in scan_cgroups() {
            println!("container {} cpu_usec={} mem={} limit={:?} net={:?}", g.id, g.usage_usec, g.mem_bytes, g.mem_limit, g.net);
        }
        assert!(!b.is_empty());
    }

    #[test]
    fn merged_usage_adds_up() {
        let mut out = HashMap::new();
        let k = WorkloadKey { kind: Kind::Docker, account_id: None, name: "x".into() };
        merge(&mut out, k.clone(), Usage { cpu_pct: 1.0, mem_bytes: 10, mem_limit_bytes: Some(100), net_rx_bps: Some(1.0), net_tx_bps: None });
        merge(&mut out, k.clone(), Usage { cpu_pct: 2.0, mem_bytes: 5, mem_limit_bytes: None, net_rx_bps: Some(2.0), net_tx_bps: Some(3.0) });
        let u = &out[&k];
        assert_eq!(u.cpu_pct, 3.0);
        assert_eq!(u.mem_bytes, 15);
        assert_eq!(u.mem_limit_bytes, Some(100));
        assert_eq!(u.net_rx_bps, Some(3.0));
        assert_eq!(u.net_tx_bps, Some(3.0));
    }
}
