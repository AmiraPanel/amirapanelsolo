//! The Security Checkup catalogue and its checks.
//!
//! Every check is read-only. Each one runs under its catalogue timeout (see
//! [`super::execute_run`]); commands it starts have their own, shorter
//! timeouts and are killed when dropped. Facts several checks share (listening
//! sockets, the firewall, sshd's settings) are probed once per run
//! ([`Probes`]).
//!
//! Ported from Amira Pro and adapted to Solo's stack: nginx instead of
//! OpenLiteSpeed, one `amira-solo` process (no amira-daemon), PHP-FPM pools,
//! /opt/amira-solo. What a fresh install looks like was checked against
//! installer/solo: the ports it opens (lib/setup.sh `setup_firewall`,
//! lib/postfix.sh, lib/dovecot.sh, lib/proftpd.sh), the services it binds to
//! loopback, the fail2ban jails it writes — so a correctly installed server
//! passes everything the installer is responsible for. Pro checks that
//! cannot apply are left out (enforced 2FA and idle timeout: Solo has one
//! owner and no session policy; storage volumes; mail gateways) and Solo
//! ones added (nginx, PHP hardening).

use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::OnceCell;

use super::parse::{self, Listener, Reach, SshdSettings, UfwStatus};
use super::{CheckDef, CheckupContext, FixOffer, Outcome, Severity};

// ---------------------------------------------------------------------------
// Catalogue
// ---------------------------------------------------------------------------

const fn def(
    id: &'static str,
    category: &'static str,
    title: &'static str,
    severity: Severity,
    timeout_secs: u64,
    why: &'static str,
) -> CheckDef {
    CheckDef {
        id,
        category,
        title,
        severity,
        why,
        timeout_secs,
    }
}

/// Every check, in display order within its category.
pub const CATALOG: &[CheckDef] = &[
    // ── Panel ──────────────────────────────────────────────────────────
    def("panel.admin_2fa", "panel", "Panel accounts use two-factor sign-in", Severity::High, 15,
        "The panel controls every site, mailbox and database on the server. With a password alone, one phished or reused password is enough to take it over."),
    def("panel.admin_ip_allowlist", "panel", "Panel access limited to known addresses", Severity::Info, 15,
        "An allowlist of IP addresses stops stolen panel credentials from being used anywhere else. Optional: only useful when you work from fixed addresses."),
    def("panel.api_keys", "panel", "API keys are limited and in use", Severity::Medium, 15,
        "An API key (also the one an AI assistant uses over MCP) works without a password or 2FA. A forgotten full-access key is a permanent back door if it leaks from a script, a CI system or a laptop."),
    def("panel.version", "panel", "The panel is up to date", Severity::Medium, 15,
        "Panel releases include security fixes; an outdated panel keeps known holes open."),
    def("panel.certificate", "panel", "The panel's certificate is valid", Severity::High, 15,
        "The panel presents this certificate on port 443. If it expires or is self-signed, browsers warn — and people learn to click warnings away, which is what attackers rely on."),
    def("panel.certificate_renewal", "panel", "Automatic certificate renewal works", Severity::High, 20,
        "Let's Encrypt certificates last 90 days. The panel renews them in the background; if that stops, every certificate expires within three months."),
    def("panel.process_owners", "panel", "Panel and site code do not run as root", Severity::High, 20,
        "The panel and every site's PHP, apps and editors are meant to run as unprivileged users. Anything of theirs running as root turns a single website bug into a full server takeover."),
    // ── System ─────────────────────────────────────────────────────────
    def("system.security_updates", "system", "No security updates are waiting", Severity::High, 120,
        "Pending security updates are publicly documented holes that attackers scan for."),
    def("system.auto_updates", "system", "Automatic security updates are on", Severity::Medium, 30,
        "With unattended-upgrades, Ubuntu installs security fixes daily without waiting for someone to log in."),
    def("system.reboot_required", "system", "No reboot is pending", Severity::Medium, 10,
        "Kernel and core-library updates only take effect after a reboot; until then the server keeps running the vulnerable versions."),
    def("system.ssh_root_login", "system", "Root cannot log in over SSH with a password", Severity::High, 20,
        "Bots try root passwords on every server around the clock. A key-only root login makes those attempts useless."),
    def("system.ssh_password_auth", "system", "SSH accepts keys only", Severity::Medium, 20,
        "Password logins can be brute-forced or phished; SSH keys cannot be guessed."),
    def("system.ssh_hardening", "system", "SSH settings are hardened", Severity::Medium, 20,
        "Empty-password logins let anyone in; X11 forwarding and unlimited attempts add attack surface for no benefit on a server."),
    // ── Network ────────────────────────────────────────────────────────
    def("network.firewall", "network", "The firewall is on", Severity::Critical, 20,
        "ufw is the server's outer wall: it keeps databases, admin consoles and internal services out of reach even when one of them listens on every address by mistake."),
    def("network.public_ports", "network", "Only expected ports are open to the internet", Severity::High, 20,
        "Every open port is something an attacker can probe. Only the panel, web, mail, DNS and SSH ports need to be reachable."),
    def("network.loopback_services", "network", "Internal services listen on 127.0.0.1 only", Severity::High, 20,
        "Databases, Redis, the PowerDNS API, Rspamd's controller, the panel backend and the terminal sessions trust their callers. Reachable from outside, they are one firewall mistake (or one Docker port) away from exposure."),
    def("network.ftp_plain", "network", "FTP logins are encrypted", Severity::Medium, 15,
        "Plain FTP sends passwords and files unencrypted; anyone on the network path can read them."),
    def("network.tunnel_connector", "network", "The Cloudflare Tunnel connector is up", Severity::High, 15,
        "Hostnames served through Cloudflare Tunnel only answer while cloudflared on this server is connected to Cloudflare."),
    def("network.tunnel_origin_exposed", "network", "Tunnel-only mode keeps the origin closed", Severity::High, 20,
        "In tunnel-only mode visitors must come through Cloudflare (and Cloudflare Access). An open web port lets anyone who knows the server's address skip both."),
    // ── Web server ─────────────────────────────────────────────────────
    def("web.nginx_config", "web", "The web server configuration is valid", Severity::High, 20,
        "nginx refuses to reload a broken configuration: the next change (a new site, a certificate, a block) silently does not apply, and a restart takes every site down."),
    def("web.server_tokens", "web", "The web server does not announce its version", Severity::Low, 15,
        "An nginx version in every error page and header tells scanners which known holes to try first."),
    def("web.php_hardening", "web", "PHP cannot run system commands", Severity::High, 15,
        "With exec, shell_exec, system, passthru, proc_open and popen allowed, a web shell uploaded through one plugin hole can run any command as the site's user. PHP Hardening turns them off."),
    // ── Protection ─────────────────────────────────────────────────────
    def("protection.fail2ban", "protection", "Brute-force protection (fail2ban) is active", Severity::High, 45,
        "fail2ban blocks addresses that keep guessing SSH, mail, webmail and FTP passwords. Without it, password guessing runs unthrottled."),
    def("protection.waf", "protection", "The web application firewall is on", Severity::Medium, 20,
        "ModSecurity with the OWASP rules blocks common attacks (SQL injection, file inclusion, scanners) before they reach the sites' code."),
    def("protection.bot_auto_protect", "protection", "Attackers are blocked automatically", Severity::Medium, 15,
        "AI attack tools try thousands of variants and probe for leaked files within minutes; a block that waits for a click comes too late. Auto-protect blocks scanners, login campaigns, repeat WAF offenders and trap-URL hits for a limited time."),
    def("protection.antivirus_definitions", "protection", "Virus definitions are current", Severity::Medium, 15,
        "Malware scans only find what the definitions know; new web shells appear every day."),
    def("protection.malware_scans", "protection", "Websites are scanned for malware regularly", Severity::Low, 15,
        "Hacked sites are usually found by their visitors or by a blocklist first. A scheduled scan of /home finds web shells and injected code early."),
    def("protection.rootkit", "protection", "Rootkit scans are clean", Severity::High, 15,
        "rkhunter and chkrootkit look for signs that the server itself is compromised."),
    def("protection.lynis", "protection", "Lynis hardening score", Severity::Medium, 15,
        "Lynis checks hundreds of system settings; a low hardening index means many defaults were never tightened."),
    def("protection.rbl", "protection", "The server's IP addresses are not on spam blocklists", Severity::High, 15,
        "A listed IP means mail from every site on the server is rejected or lands in spam — and usually that something on the server sent spam."),
    // ── Mail ───────────────────────────────────────────────────────────
    def("mail.open_relay", "mail", "The mail server is not an open relay", Severity::Critical, 45,
        "An open relay forwards anyone's mail; spammers find one within hours and the server's IP is blocklisted everywhere."),
    def("mail.domain_auth", "mail", "Mail domains publish SPF, DKIM and DMARC", Severity::Medium, 120,
        "Without them, anyone can send mail that looks like it comes from these domains, and big providers (Gmail, Outlook) put real mail in spam."),
    def("mail.tls_certificates", "mail", "Mail services present a valid certificate", Severity::High, 30,
        "Mail apps refuse — or warn on — an expired or self-signed certificate, and people get used to accepting it."),
    // ── Hosting ────────────────────────────────────────────────────────
    def("hosting.ssl_expiry", "hosting", "Website certificates are renewing", Severity::High, 15,
        "Sites with an expired certificate show a full-page browser warning, and visitors are trained to click through warnings."),
    def("hosting.https", "hosting", "Websites use HTTPS", Severity::Info, 15,
        "Without HTTPS, logins and form data travel unencrypted."),
    def("hosting.php_eol", "hosting", "Sites run supported PHP versions", Severity::Medium, 15,
        "PHP versions past their end of life get no security fixes; known holes stay open for good."),
    def("hosting.world_writable", "hosting", "No world-writable files in websites", Severity::Medium, 180,
        "A file anyone on the server may write can be changed by any compromised process — the usual way one hacked site infects others."),
    def("hosting.backups", "hosting", "Backups are recent and succeeding", Severity::Medium, 15,
        "After ransomware, a hack or a mistake, a recent backup is the only way back."),
];

/// The catalogue entry for `id`.
#[must_use]
pub fn find(id: &str) -> Option<&'static CheckDef> {
    CATALOG.iter().find(|d| d.id == id)
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/// Output of a finished command.
#[derive(Debug, Clone)]
pub struct CmdOut {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOut {
    #[must_use]
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }

    /// The first non-empty stderr line (or stdout's), for messages.
    #[must_use]
    pub fn first_error_line(&self) -> String {
        self.stderr
            .lines()
            .chain(self.stdout.lines())
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("no output")
            .chars()
            .take(300)
            .collect()
    }
}

/// Run a command with a timeout (killed when it overruns). `Err` when it
/// could not start or did not finish.
pub async fn run(program: &str, args: &[&str], secs: u64) -> Result<CmdOut, String> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(crate::sudo::route(program, args))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("LC_ALL", "C")
        .kill_on_drop(true);
    match tokio::time::timeout(Duration::from_secs(secs), cmd.output()).await {
        Err(_) => Err(format!("`{program}` did not finish within {secs} seconds")),
        Ok(Err(e)) => Err(format!("could not run `{program}`: {e}")),
        Ok(Ok(o)) => Ok(CmdOut {
            code: o.status.code(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        }),
    }
}

/// `sudo -n <args>`; a refusal by sudo itself becomes an `Err` that says so.
pub async fn sudo(args: &[&str], secs: u64) -> Result<CmdOut, String> {
    let mut full = vec!["-n"];
    full.extend_from_slice(args);
    let out = run("sudo", &full, secs).await?;
    if sudo_refused(&out.stderr) {
        return Err(format!(
            "the panel is not allowed to run `{}` (its sudo rule is missing — run the panel upgrade)",
            args.join(" ")
        ));
    }
    Ok(out)
}

/// Whether sudo itself refused (no rule, or a password would be needed).
#[must_use]
pub fn sudo_refused(stderr: &str) -> bool {
    let e = stderr.to_ascii_lowercase();
    e.contains("a password is required") || e.contains("is not allowed to execute") || e.contains("not in the sudoers")
}

/// Run the root helper (`security-checkup.sh`, installer/solo/lib/sudoers.sh).
pub async fn helper(args: &[&str], secs: u64) -> Result<CmdOut, String> {
    let mut full = vec![super::HELPER];
    full.extend_from_slice(args);
    sudo(&full, secs).await
}

async fn setting(db: &sqlx::PgPool, key: &str) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT value FROM panel_settings WHERE key = $1")
        .bind(key)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
}

/// Keep at most `n` items, noting how many more there were.
fn cap(mut items: Vec<String>, n: usize) -> Vec<String> {
    if items.len() > n {
        let more = items.len() - n;
        items.truncate(n);
        items.push(format!("… and {more} more"));
    }
    items
}

fn days_until(t: DateTime<Utc>) -> i64 {
    (t - Utc::now()).num_days()
}

fn days_since(t: DateTime<Utc>) -> i64 {
    (Utc::now() - t).num_days()
}

/// "today", "1 day ago", "N days ago".
fn ago(t: DateTime<Utc>) -> String {
    match days_since(t) {
        d if d <= 0 => "today".to_owned(),
        1 => "1 day ago".to_owned(),
        d => format!("{d} days ago"),
    }
}

fn file_age_days(path: &str) -> Option<i64> {
    let m = std::fs::metadata(path).ok()?.modified().ok()?;
    let t: DateTime<Utc> = m.into();
    Some(days_since(t))
}

/// Run futures with at most `limit` at a time (each in its own task, aborted
/// if the caller is dropped); results in completion order.
async fn bounded_join<F, T>(limit: usize, futures: impl IntoIterator<Item = F>) -> Vec<T>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let permits = std::sync::Arc::new(tokio::sync::Semaphore::new(limit.max(1)));
    let mut set = tokio::task::JoinSet::new();
    for fut in futures {
        let permits = permits.clone();
        set.spawn(async move {
            let _permit = permits.acquire_owned().await;
            fut.await
        });
    }
    let mut out = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(v) = joined {
            out.push(v);
        }
    }
    out
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

// ---------------------------------------------------------------------------
// Shared probes
// ---------------------------------------------------------------------------

/// FTP as configured.
#[derive(Debug, Clone, Default)]
pub struct FtpState {
    pub installed: bool,
    pub ftp_enabled: bool,
    pub ftp_port: u16,
    pub allow_plain: bool,
    pub sftp_enabled: bool,
    pub sftp_port: Option<u16>,
    pub passive: Option<(u16, u16)>,
}

/// Facts several checks need, probed once per run.
#[derive(Default)]
pub struct Probes {
    listeners: OnceCell<Result<Vec<Listener>, String>>,
    ufw: OnceCell<Result<UfwStatus, String>>,
    sshd: OnceCell<Result<SshdSettings, String>>,
    root_keys: OnceCell<Result<usize, String>>,
    ftp: OnceCell<FtpState>,
}

impl Probes {
    pub async fn listeners(&self) -> &Result<Vec<Listener>, String> {
        self.listeners
            .get_or_init(|| async {
                let out = run("ss", &["-H", "-ltnu"], 15).await?;
                if !out.ok() {
                    return Err(format!("ss failed: {}", out.first_error_line()));
                }
                Ok(parse::parse_ss(&out.stdout))
            })
            .await
    }

    pub async fn ufw(&self) -> &Result<UfwStatus, String> {
        self.ufw
            .get_or_init(|| async {
                if !std::path::Path::new("/usr/sbin/ufw").exists() {
                    return Err("ufw is not installed".to_owned());
                }
                let out = sudo(&["/usr/sbin/ufw", "status", "verbose"], 20).await?;
                if !out.ok() {
                    return Err(format!("ufw status failed: {}", out.first_error_line()));
                }
                Ok(parse::parse_ufw_status(&out.stdout))
            })
            .await
    }

    pub async fn sshd(&self) -> &Result<SshdSettings, String> {
        self.sshd
            .get_or_init(|| async {
                let out = helper(&["probe", "ssh"], 15).await?;
                if !out.ok() {
                    return Err(format!(
                        "could not read the SSH settings: {}",
                        out.first_error_line()
                    ));
                }
                Ok(parse::parse_sshd_t(&out.stdout))
            })
            .await
    }

    /// Usable keys in root's authorized_keys.
    pub async fn root_keys(&self) -> &Result<usize, String> {
        self.root_keys
            .get_or_init(|| async {
                let out = helper(&["probe", "root-keys"], 15).await?;
                if !out.ok() {
                    return Err(format!(
                        "could not read root's SSH keys: {}",
                        out.first_error_line()
                    ));
                }
                Ok(parse::usable_authorized_keys(&out.stdout))
            })
            .await
    }

    /// FTP as configured in ProFTPD's files (Solo has no FTP policy page:
    /// the installer's lib/proftpd.sh config is the source of truth).
    pub async fn ftp(&self, _ctx: &CheckupContext) -> &FtpState {
        self.ftp
            .get_or_init(|| async {
                let conf = std::fs::read_to_string("/etc/proftpd/proftpd.conf").ok();
                let installed = conf.is_some();
                let mut all = conf.clone().unwrap_or_default();
                for extra in ["/etc/proftpd/tls.conf", "/etc/proftpd/sftp.conf"] {
                    if let Ok(t) = std::fs::read_to_string(extra) {
                        all.push('\n');
                        all.push_str(&t);
                    }
                }
                let ftp_port = parse::proftpd_port(&all).unwrap_or(21);
                let listening = match self.listeners().await {
                    Ok(l) => l.iter().any(|x| x.proto == "tcp" && x.port == ftp_port),
                    Err(_) => false,
                };
                let active = run("systemctl", &["is-active", "proftpd"], 10)
                    .await
                    .is_ok_and(|o| o.stdout.trim() == "active");
                FtpState {
                    installed,
                    ftp_enabled: installed && (active || listening),
                    ftp_port,
                    allow_plain: !parse::proftpd_tls_required(&all),
                    sftp_enabled: false,
                    sftp_port: None,
                    passive: conf.as_deref().and_then(parse::proftpd_passive_ports),
                }
            })
            .await
    }
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

/// Evaluate one check.
pub async fn evaluate(def: &CheckDef, ctx: &CheckupContext, probes: &Probes) -> Outcome {
    let result = match def.id {
        "panel.admin_2fa" => admin_2fa(ctx).await,
        "panel.admin_ip_allowlist" => admin_ip_allowlist(ctx).await,
        "panel.api_keys" => api_keys(ctx).await,
        "panel.version" => panel_version(ctx).await,
        "panel.certificate" => panel_certificate(ctx).await,
        "panel.certificate_renewal" => certificate_renewal(ctx).await,
        "panel.process_owners" => process_owners().await,
        "system.security_updates" => security_updates().await,
        "system.auto_updates" => auto_updates().await,
        "system.reboot_required" => Ok(reboot_required()),
        "system.ssh_root_login" => ssh_root_login(probes).await,
        "system.ssh_password_auth" => ssh_password_auth(probes).await,
        "system.ssh_hardening" => ssh_hardening(probes).await,
        "network.firewall" => firewall(probes).await,
        "network.public_ports" => public_ports(ctx, probes).await,
        "network.loopback_services" => loopback_services(probes).await,
        "network.ftp_plain" => ftp_plain(ctx, probes).await,
        "network.tunnel_connector" => tunnel_connector(ctx).await,
        "network.tunnel_origin_exposed" => tunnel_origin_exposed(ctx, probes).await,
        "web.nginx_config" => nginx_config().await,
        "web.server_tokens" => server_tokens().await,
        "web.php_hardening" => php_hardening(ctx).await,
        "protection.fail2ban" => fail2ban().await,
        "protection.waf" => waf(ctx).await,
        "protection.bot_auto_protect" => bot_auto_protect(ctx).await,
        "protection.antivirus_definitions" => antivirus_definitions().await,
        "protection.malware_scans" => malware_scans(ctx).await,
        "protection.rootkit" => rootkit(ctx).await,
        "protection.lynis" => lynis(ctx).await,
        "protection.rbl" => rbl(ctx).await,
        "mail.open_relay" => open_relay(ctx).await,
        "mail.domain_auth" => domain_auth(ctx).await,
        "mail.tls_certificates" => mail_tls().await,
        "hosting.ssl_expiry" => ssl_expiry(ctx).await,
        "hosting.https" => https(ctx).await,
        "hosting.php_eol" => php_eol(ctx).await,
        "hosting.world_writable" => world_writable(ctx).await,
        "hosting.backups" => backups(ctx).await,
        other => Err(format!("unknown check {other}")),
    };
    result.unwrap_or_else(Outcome::error)
}

type CheckResult = Result<Outcome, String>;

fn db_err(e: sqlx::Error) -> String {
    format!("database query failed: {e}")
}

// ---------------------------------------------------------------------------
// Panel
// ---------------------------------------------------------------------------

async fn admin_2fa(ctx: &CheckupContext) -> CheckResult {
    let rows: Vec<(String, bool)> = sqlx::query_as(
        "SELECT email, COALESCE(totp_enabled, FALSE) FROM accounts WHERE role = 'admin' AND status = 'active' ORDER BY email",
    )
    .fetch_all(&ctx.db)
    .await
    .map_err(db_err)?;
    let without: Vec<String> = rows
        .iter()
        .filter(|(_, t)| !t)
        .map(|(e, _)| e.clone())
        .collect();
    if without.is_empty() {
        return Ok(Outcome::pass(format!(
            "All {} sign in with two-factor authentication.",
            plural(rows.len(), "admin account", "admin accounts")
        )));
    }
    Ok(Outcome::fail(
        Severity::High,
        format!(
            "{} of {} {} in with a password only: {}.",
            without.len(),
            plural(rows.len(), "admin account", "admin accounts"),
            if without.len() == 1 { "signs" } else { "sign" },
            without.join(", ")
        ),
        "Each of these accounts: Account → Security → Two-factor authentication, scan the QR code with an authenticator app. The panel controls every site, mailbox and database here.",
    )
    .items(without))
}

async fn admin_ip_allowlist(ctx: &CheckupContext) -> CheckResult {
    let raw = setting(&ctx.db, "admin_allowed_ips")
        .await
        .unwrap_or_default();
    let ips: Vec<String> = serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default();
    Ok(if ips.is_empty() {
        Outcome::warn(
            Severity::Info,
            "Admins can sign in from any IP address.",
            "Optional: if you always work from fixed addresses (office, VPN), list them under Settings → Security → Admin IP allowlist — your own current address first, or you lock yourself out.",
        )
    } else {
        Outcome::pass(format!(
            "Admin access is limited to {}.",
            plural(ips.len(), "address or range", "addresses or ranges")
        ))
    })
}

async fn api_keys(ctx: &CheckupContext) -> CheckResult {
    type KeyRow = (
        String,
        String,
        String,
        String,
        serde_json::Value,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
    );
    let rows: Vec<KeyRow> = sqlx::query_as(
        "SELECT k.name, k.key_prefix, a.email, a.role, k.permissions, k.last_used_at, k.created_at, k.expires_at \
         FROM api_keys k JOIN accounts a ON a.id = k.account_id \
         WHERE NOT k.is_revoked AND (k.expires_at IS NULL OR k.expires_at > NOW()) ORDER BY k.created_at",
    )
    .fetch_all(&ctx.db)
    .await
    .map_err(db_err)?;
    let now = Utc::now();
    let mut stale_full = Vec::new();
    let mut other = Vec::new();
    for (name, prefix, email, role, perms, last_used, created, expires) in &rows {
        let scopes: Vec<&str> = perms
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        let full = role == "admin" && scopes.iter().any(|s| *s == "*" || *s == "admin");
        let idle_days = (now - last_used.unwrap_or(*created)).num_days();
        let label = format!("\"{name}\" ({prefix}…) of {email}");
        if full && idle_days > 90 {
            stale_full.push(format!(
                "{label}: full admin access, {}",
                if last_used.is_some() {
                    format!("unused for {idle_days} days")
                } else {
                    format!("never used in {idle_days} days")
                }
            ));
        } else if idle_days > 90 {
            other.push(format!("{label}: unused for {idle_days} days"));
        } else if full && expires.is_none() {
            other.push(format!("{label}: full admin access with no expiry"));
        }
    }
    let rec = "Revoke keys nobody uses (Account → API Keys). Give scripts the narrowest scope that works (read, deploy or manage instead of * / admin) and an expiry date.";
    Ok(if !stale_full.is_empty() {
        let mut items = stale_full;
        items.extend(other);
        Outcome::fail(
            Severity::Medium,
            format!(
                "{} need attention.",
                plural(items.len(), "API key", "API keys")
            ),
            rec,
        )
        .items(items)
    } else if !other.is_empty() {
        Outcome::warn(
            Severity::Low,
            format!(
                "{} could be tightened.",
                plural(other.len(), "API key", "API keys")
            ),
            rec,
        )
        .items(other)
    } else if rows.is_empty() {
        Outcome::pass("No active API keys.")
    } else {
        Outcome::pass(format!(
            "{} active, all in use and none with unlimited admin access forever.",
            plural(rows.len(), "API key", "API keys")
        ))
    })
}

async fn panel_version(ctx: &CheckupContext) -> CheckResult {
    let installed = env!("CARGO_PKG_VERSION");
    let current =
        semver::Version::parse(installed).map_err(|e| format!("bad version {installed}: {e}"))?;
    let versions: Vec<String> = sqlx::query_scalar("SELECT version FROM panel_updates")
        .fetch_all(&ctx.db)
        .await
        .map_err(db_err)?;
    let newest = versions
        .iter()
        .filter_map(|v| semver::Version::parse(v.trim_start_matches('v')).ok())
        .filter(|v| *v > current)
        .max();
    let checking = setting(&ctx.db, "update_check_enabled")
        .await
        .is_none_or(|v| v.trim() != "false");
    let last_check = setting(&ctx.db, "last_update_check")
        .await
        .and_then(|v| {
            DateTime::parse_from_rfc3339(v.trim()).ok().or_else(|| {
                chrono::DateTime::parse_from_str(v.trim(), "%Y-%m-%d %H:%M:%S%.f%#z").ok()
            })
        })
        .map(|d| d.with_timezone(&Utc));
    if let Some(v) = newest {
        return Ok(Outcome::warn(
            Severity::Medium,
            format!("Amira Solo {v} is available; this server runs {installed}."),
            "Upgrade from Administration → Settings → Updates (the panel backs itself up first), or run the upgrade script on the server.",
        )
        .items(vec![v.to_string()])
        .detail("installed", installed)
        .detail("latest", v.to_string()));
    }
    if !checking {
        return Ok(Outcome::warn(
            Severity::Low,
            format!("This server runs {installed}, but the automatic update check is turned off, so new security releases go unnoticed."),
            "Turn the update check back on (Settings → Updates).",
        ));
    }
    if let Some(t) = last_check.filter(|t| days_since(*t) > 3) {
        return Ok(Outcome::warn(
            Severity::Low,
            format!("The panel last reached the update server {} days ago (installed: {installed}).", days_since(t)),
            "Check that the server can reach amirapanel.com over HTTPS (DNS, outgoing firewall), then use Settings → Updates → Check now.",
        ));
    }
    Ok(Outcome::pass(format!(
        "Amira Solo {installed} is the latest release."
    )))
}

/// Does the certificate name list cover `host` (exact or one-level wildcard)?
fn names_cover(names: &[String], host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    names.iter().any(|n| {
        let n = n.to_ascii_lowercase();
        n == host
            || n.strip_prefix("*.")
                .is_some_and(|suffix| host.split_once('.').is_some_and(|(_, rest)| rest == suffix))
    })
}

/// The certificate nginx presents for the panel hostname on 443 (Solo's
/// panel server block, /etc/nginx/sites-available/amira-solo-panel.conf).
async fn panel_cert_facts(ctx: &CheckupContext) -> Result<Option<(String, DateTime<Utc>, bool, Vec<String>, String)>, String> {
    let host = setting(&ctx.db, "hostname").await.unwrap_or_default();
    let sni = if host.is_empty() || host == "localhost" { "localhost".to_owned() } else { host.clone() };
    let Some(der) = fetch_cert(443, &sni).await? else { return Ok(None) };
    let (not_after, self_signed, names) = cert_facts(&der)?;
    let issuer = x509_parser::parse_x509_certificate(&der)
        .map(|(_, c)| c.issuer().to_string())
        .unwrap_or_default();
    Ok(Some((host, not_after, self_signed, names, issuer)))
}

async fn panel_certificate(ctx: &CheckupContext) -> CheckResult {
    let Some((host, not_after, self_signed, names, issuer)) = panel_cert_facts(ctx).await? else {
        return Ok(Outcome::fail(
            Severity::High,
            "nginx does not answer HTTPS on port 443, so the panel has no working certificate.",
            "Check nginx (systemctl status nginx) and finish the setup wizard's certificate step (SSL/TLS).",
        ));
    };
    let days = days_until(not_after);
    let base = |o: Outcome| {
        o.detail("expires_at", not_after)
            .detail("issuer", &issuer)
            .detail("names", &names)
    };
    if days < 0 {
        return Ok(base(Outcome::fail(
            Severity::Critical,
            format!("The panel certificate expired {} days ago ({}).", -days, not_after.format("%Y-%m-%d")),
            "Renew it now: SSL/TLS → the panel hostname (the hostname must resolve to this server and port 80 must be open).",
        )));
    }
    if days < 14 {
        return Ok(base(Outcome::fail(
            Severity::High,
            format!("The panel certificate expires in {days} days ({}).", not_after.format("%Y-%m-%d")),
            "Renewal should have happened 30 days before expiry — see \"Automatic certificate renewal works\". Renew it from SSL/TLS.",
        )));
    }
    if self_signed {
        return Ok(base(Outcome::warn(
            Severity::Medium,
            "The panel uses a self-signed certificate: browsers show a security warning.",
            "Point the panel hostname's DNS at this server, then issue a free Let's Encrypt certificate (setup wizard, or SSL/TLS).",
        )));
    }
    if !host.is_empty() && host != "localhost" && !names_cover(&names, &host) {
        return Ok(base(Outcome::warn(
            Severity::Medium,
            format!("The panel certificate does not cover the panel hostname {host} (it covers: {}).", names.join(", ")),
            "Issue the panel certificate again for the current hostname (setup wizard → hostname, or SSL/TLS).",
        )
        .items(vec![host])));
    }
    Ok(base(Outcome::pass(format!(
        "Valid for {days} more days (until {}), covers {}.",
        not_after.format("%Y-%m-%d"),
        if host.is_empty() { names.join(", ") } else { host }
    ))))
}

async fn certificate_renewal(ctx: &CheckupContext) -> CheckResult {
    let window = i64::try_from(ctx.renewal_days).unwrap_or(30);
    let mut problems = Vec::new();
    let mut severity = Severity::Medium;
    if let Some((_, not_after, self_signed, _, issuer)) = panel_cert_facts(ctx).await? {
        let days = days_until(not_after);
        let lets_encrypt = !self_signed && issuer.contains("Let's Encrypt");
        if lets_encrypt && days < window - 3 {
            severity = Severity::High;
            problems.push(format!(
                "the panel certificate should have been renewed {} days ago (it renews {window} days before expiry; {days} days are left)",
                window - days
            ));
        }
    }
    // Site certificates the renewer should have renewed by now.
    let late: Vec<(String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT domain, ssl_expiry FROM domains WHERE status = 'active' AND ssl_enabled AND COALESCE(ssl_auto_renew, TRUE) \
         AND ssl_expiry IS NOT NULL AND ssl_expiry < NOW() + make_interval(days => $1) ORDER BY ssl_expiry LIMIT 20",
    )
    .bind(i32::try_from(window - 3).unwrap_or(27))
    .fetch_all(&ctx.db)
    .await
    .map_err(db_err)?;
    for (d, t) in &late {
        problems.push(format!("{d}: {} days left and not renewed yet", days_until(*t)));
    }
    if problems.is_empty() {
        return Ok(Outcome::pass(format!(
            "Renewal is on schedule: certificates renew {window} days before they expire."
        )));
    }
    Ok(Outcome::fail(
        severity,
        format!("Certificate renewal is behind: {}.", plural(problems.len(), "certificate is late", "certificates are late")),
        "Renewal needs the name's DNS pointing at this server (or a Cloudflare DNS token for DNS-01) and port 80 open to /.well-known/acme-challenge/. Check journalctl -u amira-solo | grep -i ssl, then renew by hand from SSL/TLS.",
    )
    .items(cap(problems, 20)))
}

async fn process_owners() -> CheckResult {
    let out = run("ps", &["-eo", "user:32=,comm=,args="], 15).await?;
    if !out.ok() {
        return Err(format!("ps failed: {}", out.first_error_line()));
    }
    let problems = parse::root_process_problems(&parse::parse_ps(&out.stdout));
    if problems.is_empty() {
        return Ok(Outcome::pass(
            "The panel runs as amira; no account's code runs as root.",
        ));
    }
    Ok(Outcome::fail(
        Severity::High,
        format!("{} with more privileges than they should have.", plural(problems.len(), "process runs", "processes run")),
        "Restart the panel from its systemd unit (it runs as User=amira): systemctl restart amira-solo. For a site process running as root, find what started it (ps -o pid,ppid,user,args -p <pid>), stop it, and start the app from the panel so it runs as its account.",
    )
    .items(cap(problems, 20)))
}

// ---------------------------------------------------------------------------
// System
// ---------------------------------------------------------------------------

async fn security_updates() -> CheckResult {
    let out = run(
        "apt-get",
        &["-s", "-o", "Debug::NoLocking=true", "dist-upgrade"],
        100,
    )
    .await?;
    if !out.ok() {
        return Err(format!(
            "apt-get -s dist-upgrade failed: {}",
            out.first_error_line()
        ));
    }
    let pending = parse::parse_apt_simulation(&out.stdout);
    let security: Vec<String> = pending
        .iter()
        .filter(|p| p.security)
        .map(|p| p.package.clone())
        .collect();
    let others = pending.len() - security.len();
    let lists_age = file_age_days("/var/lib/apt/periodic/update-success-stamp")
        .or_else(|| file_age_days("/var/lib/apt/lists"));
    let stale = lists_age.filter(|d| *d > 7);
    if !security.is_empty() {
        return Ok(Outcome::fail(
            Severity::High,
            format!(
                "{} waiting{}.",
                plural(security.len(), "security update is", "security updates are"),
                if others > 0 { format!(" (plus {others} other updates)") } else { String::new() }
            ),
            "Install them: sudo apt-get update && sudo apt-get upgrade (unattended-upgrades does this daily when it is on). Restart services that apt lists afterwards, or reboot in a quiet hour.",
        )
        .items(cap(security, 40))
        .detail("other_updates", others));
    }
    if let Some(d) = stale {
        return Ok(Outcome::warn(
            Severity::Low,
            format!("The package lists were last refreshed {d} days ago, so new security updates may not show up yet."),
            "Run sudo apt-get update; check that the apt-daily timer runs (systemctl list-timers apt-daily.timer) and the server can reach the Ubuntu mirrors.",
        ));
    }
    Ok(Outcome::pass(if others > 0 {
        format!("No security updates waiting ({others} other updates available).")
    } else {
        "No updates waiting.".to_owned()
    }))
}

/// The fix offered by `system.auto_updates`.
pub fn unattended_upgrades_fix() -> FixOffer {
    FixOffer::new(
        "unattended_upgrades",
        "Turn on automatic security updates",
        "Installs the unattended-upgrades package if it is missing, writes /etc/apt/apt.conf.d/20auto-upgrades \
         (Update-Package-Lists \"1\", Unattended-Upgrade \"1\"; the previous file is kept in /var/backups/amira/) and \
         enables the apt-daily and apt-daily-upgrade timers. Ubuntu then installs security updates once a day. It never \
         reboots the server. Undo: set APT::Periodic::Unattended-Upgrade \"0\" in that file.",
    )
}

async fn auto_updates() -> CheckResult {
    let installed = run(
        "dpkg-query",
        &["-W", "-f=${Status}", "unattended-upgrades"],
        15,
    )
    .await
    .is_ok_and(|o| o.stdout.contains("install ok installed"));
    if !installed {
        return Ok(Outcome::fail(
            Severity::Medium,
            "The unattended-upgrades package is not installed: security updates wait until someone installs them by hand.",
            "Install and turn on unattended-upgrades (the fix does both).",
        )
        .with_fix(unattended_upgrades_fix()));
    }
    let dump = run("apt-config", &["dump"], 15).await?;
    let periodic = parse::apt_config_value(&dump.stdout, "APT::Periodic::Unattended-Upgrade");
    let lists = parse::apt_config_value(&dump.stdout, "APT::Periodic::Update-Package-Lists");
    if !parse::apt_periodic_on(periodic.as_deref()) || !parse::apt_periodic_on(lists.as_deref()) {
        return Ok(Outcome::fail(
            Severity::Medium,
            format!(
                "unattended-upgrades is installed but switched off (Unattended-Upgrade \"{}\", Update-Package-Lists \"{}\").",
                periodic.unwrap_or_default(),
                lists.unwrap_or_default()
            ),
            "Turn it on in /etc/apt/apt.conf.d/20auto-upgrades (the fix does this).",
        )
        .with_fix(unattended_upgrades_fix()));
    }
    let timer = run("systemctl", &["is-enabled", "apt-daily-upgrade.timer"], 10)
        .await
        .map(|o| o.stdout.trim().to_owned())
        .unwrap_or_default();
    if timer != "enabled" && timer != "static" {
        return Ok(Outcome::fail(
            Severity::Medium,
            format!("Automatic updates are configured, but the apt-daily-upgrade timer that runs them is {}.", if timer.is_empty() { "missing" } else { &timer }),
            "Enable it: systemctl enable --now apt-daily.timer apt-daily-upgrade.timer (the fix does this).",
        )
        .with_fix(unattended_upgrades_fix()));
    }
    Ok(Outcome::pass(
        "unattended-upgrades installs security updates every day.",
    ))
}

fn reboot_required() -> Outcome {
    let Some(pending) = crate::services::server_reboot::pending_reboot() else {
        return Outcome::pass("No reboot is pending.");
    };
    let since = pending.since.map(days_since).unwrap_or(0);
    let kernel = pending.packages.iter().any(|p| p.starts_with("linux-"));
    Outcome::warn(
        Severity::Medium,
        format!(
            "Updates installed {} need a reboot to take effect{}.",
            if since > 0 {
                format!("{since} days ago")
            } else {
                "today".to_owned()
            },
            if kernel {
                " (including the kernel)"
            } else {
                ""
            }
        ),
        "Reboot in a quiet hour (sites and mail are unavailable for a minute or two): Server → Reboot \
         (now, or as a scheduled reboot that keeps clear of backups), or sudo reboot over SSH",
    )
    .items(pending.packages)
}

/// The fix offered by `system.ssh_root_login`.
fn ssh_root_login_fix(keys: &Result<usize, String>) -> FixOffer {
    let f = FixOffer::new(
        "ssh_root_login",
        "Allow root to log in with a key only",
        format!(
            "Writes \"PermitRootLogin prohibit-password\" to /etc/ssh/sshd_config.d/00-amira-hardening.conf, checks the \
             configuration with sshd -t and reloads SSH. Root keeps logging in with its SSH key{}; root logins with a \
             password stop working. Open SSH sessions stay connected. Undo: delete that file and run systemctl reload ssh.",
            match keys {
                Ok(n) => format!(" ({} in /root/.ssh/authorized_keys)", plural(*n, "key", "keys")),
                Err(_) => String::new(),
            }
        ),
    );
    match keys {
        Ok(0) => f.blocked(
            "Root has no SSH key in /root/.ssh/authorized_keys, so this change would lock root out of SSH. Add your key first \
             (ssh-copy-id root@this-server), log in with it in a second window, then apply the fix or set \
             PermitRootLogin prohibit-password yourself.",
        ),
        Ok(_) => f,
        Err(e) => f.blocked(format!("The panel cannot tell whether root has an SSH key ({e}).")),
    }
}

async fn ssh_root_login(probes: &Probes) -> CheckResult {
    let s = probes.sshd().await.as_ref().map_err(Clone::clone)?;
    if s.permit_root_login.is_none() {
        return Err("sshd -T did not report PermitRootLogin".to_owned());
    }
    if !s.root_login_with_password() {
        return Ok(Outcome::pass(format!(
            "PermitRootLogin {}: root cannot log in with a password.",
            s.permit_root_login.as_deref().unwrap_or("")
        )));
    }
    let keys = probes.root_keys().await;
    let fix = ssh_root_login_fix(keys);
    Ok(if s.passwords_accepted() {
        Outcome::fail(
            Severity::High,
            "Root can log in over SSH with a password (PermitRootLogin yes, password logins on).",
            "Allow root key logins only (PermitRootLogin prohibit-password), after making sure root has a working SSH key.",
        )
        .with_fix(fix)
    } else {
        Outcome::warn(
            Severity::Low,
            "PermitRootLogin is \"yes\". Password logins are off, so today only keys work — but root password logins come back the moment password authentication is turned on again.",
            "Set PermitRootLogin prohibit-password so root stays key-only whatever else changes.",
        )
        .with_fix(fix)
    })
}

/// The fix offered by `system.ssh_password_auth`.
fn ssh_password_fix(s: &SshdSettings, keys: &Result<usize, String>) -> FixOffer {
    let f = FixOffer::new(
        "ssh_password_auth",
        "Turn off SSH password logins",
        "Writes \"PasswordAuthentication no\" and \"KbdInteractiveAuthentication no\" to \
         /etc/ssh/sshd_config.d/00-amira-hardening.conf, checks the configuration with sshd -t and reloads SSH. \
         Afterwards only SSH keys work: root keeps its key; any other user — including the site users with SSH \
         access — who logs in with a password must add a key first (Hosting → SSH Keys). Open SSH sessions stay \
         connected. Undo: delete that file and run systemctl reload ssh.",
    );
    if !s.root_login_with_key() {
        return f.blocked(
            "Root may not log in over SSH here, so the panel cannot confirm that someone can still log in with a key. \
             Make sure your own user has a working key (log in with it in a second window), then set \
             PasswordAuthentication no and KbdInteractiveAuthentication no in /etc/ssh/sshd_config.d/00-amira-hardening.conf \
             and run: sshd -t && systemctl reload ssh",
        );
    }
    match keys {
        Ok(0) => f.blocked(
            "Root has no SSH key in /root/.ssh/authorized_keys, so turning off passwords would lock root out of SSH. Add your \
             key first (ssh-copy-id root@this-server) and log in with it in a second window.",
        ),
        Ok(_) => f,
        Err(e) => f.blocked(format!("The panel cannot tell whether root has an SSH key ({e}).")),
    }
}

async fn ssh_password_auth(probes: &Probes) -> CheckResult {
    let s = probes.sshd().await.as_ref().map_err(Clone::clone)?;
    if !s.passwords_accepted() {
        return Ok(Outcome::pass(
            "SSH accepts keys only (password and keyboard-interactive logins are off).",
        ));
    }
    let mut items = Vec::new();
    if s.password_authentication == Some(true) {
        items.push("PasswordAuthentication yes".to_owned());
    }
    if s.kbd_interactive == Some(true) {
        items.push("KbdInteractiveAuthentication yes".to_owned());
    }
    let keys = probes.root_keys().await;
    Ok(Outcome::fail(
        Severity::Medium,
        "SSH accepts password logins, which bots try to guess all day long.",
        "Use SSH keys only. Before turning passwords off, make sure everyone who needs SSH has a key (Hosting → SSH Keys).",
    )
    .items(items)
    .with_fix(ssh_password_fix(s, keys)))
}

/// The fix offered by `system.ssh_hardening`.
pub fn ssh_hardening_fix() -> FixOffer {
    FixOffer::new(
        "ssh_hardening",
        "Harden SSH settings",
        "Writes \"X11Forwarding no\" and \"PermitEmptyPasswords no\" to /etc/ssh/sshd_config.d/00-amira-hardening.conf, \
         checks the configuration with sshd -t and reloads SSH. Logins are not affected (graphical X11 apps over SSH \
         stop working, which servers do not need). Undo: delete that file and run systemctl reload ssh.",
    )
}

async fn ssh_hardening(probes: &Probes) -> CheckResult {
    let s = probes.sshd().await.as_ref().map_err(Clone::clone)?;
    if s.permit_empty_passwords == Some(true) {
        return Ok(Outcome::fail(
            Severity::Critical,
            "SSH accepts accounts with an EMPTY password (PermitEmptyPasswords yes).",
            "Set PermitEmptyPasswords no immediately (the fix does this).",
        )
        .items(vec!["PermitEmptyPasswords yes".to_owned()])
        .with_fix(ssh_hardening_fix()));
    }
    let mut items = Vec::new();
    if s.x11_forwarding == Some(true) {
        items.push("X11Forwarding yes".to_owned());
    }
    if let Some(n) = s.max_auth_tries.filter(|n| *n > 6) {
        items.push(format!("MaxAuthTries {n}"));
    }
    if items.is_empty() {
        return Ok(Outcome::pass("Empty passwords are refused, X11 forwarding is off, login attempts per connection are limited."));
    }
    let fixable = s.x11_forwarding == Some(true);
    let o = Outcome::warn(
        Severity::Low,
        format!("SSH settings looser than needed: {}.", items.join(", ")),
        "Set X11Forwarding no (servers do not need it) and MaxAuthTries 6 or less.",
    )
    .items(items);
    Ok(if fixable {
        o.with_fix(ssh_hardening_fix())
    } else {
        o
    })
}

// ---------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------

/// The TCP ports the installer opens (installer/solo/lib/setup.sh
/// setup_firewall, lib/postfix.sh, lib/dovecot.sh), besides SSH.
pub const PANEL_TCP_PORTS: &[(u16, &str)] = &[
    (25, "SMTP"),
    (53, "DNS TCP"),
    (80, "HTTP"),
    (443, "HTTPS"),
    (465, "SMTPS"),
    (587, "Submission"),
    (993, "IMAPS"),
    (995, "POP3S"),
    (3080, "Amira Solo panel"),
];

/// Code editor sessions (installer/solo/lib/setup.sh opens the range).
pub const CODE_EDITOR_PORTS: (u16, u16) = (11000, 11999);

/// The fix offered by `network.firewall`.
pub fn ufw_fix(ssh_ports: &[u16]) -> FixOffer {
    let ssh: Vec<String> = ssh_ports.iter().map(u16::to_string).collect();
    FixOffer::new(
        "ufw_enable",
        "Turn on the firewall with the panel's rules",
        format!(
            "Allows the panel's ports in ufw — SSH ({}), 25, 53 (TCP and UDP), 80, 443, 465, 587, 993, 995, 3080 and \
             11000-11999 (code editor), the installer's rule set — sets the default for incoming connections to \"deny\" \
             and turns ufw on. Existing rules are kept (FTP's ports stay as they are). Anything else is no longer \
             reachable from outside. Undo: Security → Firewall → turn off, or ufw disable.",
            ssh.join(", ")
        ),
    )
}

/// sshd's ports (22 when unknown).
pub async fn ssh_ports(probes: &Probes) -> Vec<u16> {
    match probes.sshd().await {
        Ok(s) if !s.ports.is_empty() => s.ports.clone(),
        _ => vec![22],
    }
}

async fn firewall(probes: &Probes) -> CheckResult {
    let ports = ssh_ports(probes).await;
    let st = match probes.ufw().await {
        Ok(st) => st,
        Err(e) if e.contains("not installed") => {
            return Ok(Outcome::fail(
                Severity::Critical,
                "ufw is not installed: the server has no firewall.",
                "Install it (apt-get install ufw), then use the fix or Security → Firewall to turn it on with the panel's rules.",
            ))
        }
        Err(e) => return Err(e.clone()),
    };
    if !st.active {
        return Ok(Outcome::fail(
            Severity::Critical,
            "The firewall (ufw) is turned off: every service listening on a public address is reachable from the internet.",
            "Turn it on with the panel's rule set (the fix), or from Security → Firewall.",
        )
        .with_fix(ufw_fix(&ports)));
    }
    if st.default_incoming.as_deref() == Some("allow") {
        return Ok(Outcome::fail(
            Severity::High,
            "The firewall is on but lets in every port it has no rule for (default incoming: allow).",
            "Set the default to deny (ufw default deny incoming) after allowing the panel's ports — the fix does both.",
        )
        .with_fix(ufw_fix(&ports)));
    }
    let ssh_open = ports
        .iter()
        .any(|p| parse::ufw_reach(st, *p, "tcp") != Reach::Blocked);
    let mut o = Outcome::pass(format!(
        "ufw is on, incoming connections are denied by default ({} rules).",
        st.rules.iter().filter(|r| !r.v6).count()
    ));
    if !ssh_open {
        o = Outcome::warn(
            Severity::Low,
            format!("ufw is on, but no rule allows SSH (port {}) — you cannot log in over SSH from outside.", ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")),
            "If that is not intended, allow it: Security → Firewall → allow the SSH port.",
        );
    }
    Ok(o)
}

/// Ports that must listen on loopback only: (from, to, service, how to fix).
pub const LOOPBACK_ONLY: &[(u16, u16, &str, &str)] = &[
    (3306, 3306, "MySQL", "bind-address = 127.0.0.1 in /etc/mysql/mysql.conf.d/mysqld.cnf, then systemctl restart mysql"),
    (33060, 33060, "MySQL X protocol", "mysqlx-bind-address = 127.0.0.1 in /etc/mysql/mysql.conf.d/mysqld.cnf, then systemctl restart mysql"),
    (5432, 5432, "PostgreSQL (panel)", "listen_addresses = 'localhost' in /etc/postgresql/16/main/postgresql.conf, then systemctl restart postgresql"),
    (5433, 5433, "PostgreSQL (hosting)", "listen_addresses = 'localhost' in /etc/postgresql/16/userdata/postgresql.conf, then systemctl restart postgresql"),
    (6379, 6379, "Redis", "bind 127.0.0.1 ::1 in /etc/redis/redis.conf, then systemctl restart redis-server"),
    (11211, 11211, "Memcached", "-l 127.0.0.1 in /etc/memcached.conf, then systemctl restart memcached"),
    (8081, 8081, "PowerDNS API", "webserver-address=127.0.0.1 in /etc/powerdns/pdns.conf, then systemctl restart pdns"),
    (4190, 4190, "Dovecot ManageSieve", "address = 127.0.0.1 in the inet_listener sieve block (/etc/dovecot/conf.d/20-managesieve.conf), then systemctl reload dovecot"),
    (11332, 11334, "Rspamd", "bind_socket = \"localhost:<port>\" in /etc/rspamd/local.d/worker-*.inc, then systemctl restart rspamd"),
    (3090, 3090, "Amira Solo backend", "[server] host = \"127.0.0.1\" in /opt/amira-solo/config/solo.toml, then systemctl restart amira-solo (nginx proxies 443 and 3080 to it)"),
    (10000, 10999, "code-server session", "code-server sessions start on 127.0.0.1 — another program uses this range; find it with ss -ltnp"),
    (13000, 13999, "Docker app", "publish the container on 127.0.0.1 (the panel does: -p 127.0.0.1:<port>:<port>); Docker ports bypass ufw"),
];

fn loopback_service(port: u16) -> Option<&'static (u16, u16, &'static str, &'static str)> {
    LOOPBACK_ONLY
        .iter()
        .find(|(a, b, _, _)| (*a..=*b).contains(&port))
}

/// Well-known names for ports that show up open.
fn port_name(port: u16) -> &'static str {
    match port {
        21 => "FTP",
        990 => "FTPS (implicit)",
        2222 => "SFTP",
        110 => "POP3 (unencrypted)",
        143 => "IMAP (unencrypted)",
        111 => "rpcbind",
        2049 => "NFS",
        9090 => "Cockpit / Prometheus",
        9100 => "node_exporter",
        8080 | 8000 | 8888 | 3000 | 5000 => "web app / development server",
        27017 => "MongoDB",
        9200 => "Elasticsearch",
        _ => "unknown service",
    }
}

async fn expected_ports(
    ctx: &CheckupContext,
    probes: &Probes,
) -> (Vec<(u16, u16)>, Vec<(u16, u16)>) {
    let mut tcp: Vec<(u16, u16)> = PANEL_TCP_PORTS.iter().map(|(p, _)| (*p, *p)).collect();
    tcp.push(CODE_EDITOR_PORTS);
    // Plain IMAP/POP3 with STARTTLS (Dovecot listens on them by default).
    tcp.push((110, 110));
    tcp.push((143, 143));
    for p in ssh_ports(probes).await {
        tcp.push((p, p));
    }
    let ftp = probes.ftp(ctx).await;
    if ftp.ftp_enabled {
        tcp.push((ftp.ftp_port, ftp.ftp_port));
        tcp.push((990, 990));
        if let Some(range) = ftp.passive {
            tcp.push(range);
        }
    }
    if ftp.sftp_enabled {
        if let Some(p) = ftp.sftp_port {
            tcp.push((p, p));
        }
    }
    // DNS, DHCP and DHCPv6 clients, NTP.
    let udp = vec![(53, 53), (67, 68), (546, 547), (123, 123)];
    (tcp, udp)
}

/// The start of the ephemeral port range (UDP sockets there are outgoing
/// query sockets of resolvers, not services).
fn ephemeral_start() -> u16 {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|p| p.parse().ok()))
        .unwrap_or(32768)
}

async fn public_ports(ctx: &CheckupContext, probes: &Probes) -> CheckResult {
    let listeners = probes.listeners().await.as_ref().map_err(Clone::clone)?;
    let ufw = probes.ufw().await.as_ref().ok();
    let (tcp_ok, udp_ok) = expected_ports(ctx, probes).await;
    let eph = ephemeral_start();
    let mut open = Vec::new();
    let mut restricted = Vec::new();
    let mut firewalled = Vec::new();
    let mut expected_seen = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for l in listeners.iter().filter(|l| l.scope.is_exposed()) {
        if !seen.insert((l.proto.clone(), l.port)) {
            continue;
        }
        if loopback_service(l.port).is_some() {
            continue; // judged by network.loopback_services
        }
        let allowed = if l.proto == "udp" { &udp_ok } else { &tcp_ok };
        if allowed.iter().any(|(a, b)| (*a..=*b).contains(&l.port)) {
            expected_seen.push(format!("{}/{}", l.proto, l.port));
            continue;
        }
        if l.proto == "udp" && l.port >= eph {
            continue;
        }
        let label = format!(
            "{}/{} ({}) on {}",
            l.proto,
            l.port,
            port_name(l.port),
            if l.addr.is_empty() { "*" } else { &l.addr }
        );
        match ufw.map_or(Reach::Open, |st| parse::ufw_reach(st, l.port, &l.proto)) {
            Reach::Open => open.push(label),
            Reach::Restricted => restricted.push(label),
            Reach::Blocked => firewalled.push(label),
        }
    }
    let rec = "Close what you do not use: stop the service, make it listen on 127.0.0.1, or remove its firewall rule (Security → Firewall). \
               An app you deployed should listen on 127.0.0.1 and be published through its domain (nginx proxies to it).";
    if !open.is_empty() {
        return Ok(Outcome::fail(
            Severity::High,
            format!(
                "{} reachable from the internet that the panel does not use.",
                plural(open.len(), "port is", "ports are")
            ),
            rec,
        )
        .items(open)
        .detail("allowed_from_some_addresses", &restricted)
        .detail("listening_but_firewalled", &firewalled)
        .detail("expected_open", &expected_seen));
    }
    if !restricted.is_empty() {
        return Ok(Outcome::warn(
            Severity::Low,
            format!(
                "{} reachable from the addresses some firewall rule allows.",
                plural(restricted.len(), "extra port is", "extra ports are")
            ),
            "Check that each of these rules is still needed (Security → Firewall).",
        )
        .items(restricted)
        .detail("listening_but_firewalled", &firewalled)
        .detail("expected_open", &expected_seen));
    }
    Ok(Outcome::pass(if firewalled.is_empty() {
        "Only the panel's own ports are reachable from outside.".to_owned()
    } else {
        format!(
            "Only the panel's own ports are reachable from outside ({} listening on all addresses but blocked by the firewall: {}).",
            plural(firewalled.len(), "other port is", "other ports are"),
            firewalled.join(", ")
        )
    })
    .detail("listening_but_firewalled", &firewalled)
    .detail("expected_open", &expected_seen))
}

async fn loopback_services(probes: &Probes) -> CheckResult {
    let listeners = probes.listeners().await.as_ref().map_err(Clone::clone)?;
    let ufw = probes.ufw().await.as_ref().ok();
    let mut exposed = Vec::new();
    let mut firewalled = Vec::new();
    let mut how: BTreeMap<String, String> = BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut checked = 0_usize;
    for l in listeners.iter().filter(|l| l.proto == "tcp") {
        let Some((_, _, name, fix)) = loopback_service(l.port) else {
            continue;
        };
        checked += 1;
        if !l.scope.is_exposed() || !seen.insert(l.port) {
            continue;
        }
        let docker = (13000..=13999).contains(&l.port);
        // Docker publishes ports through its own iptables chains, before ufw.
        let reach = if docker {
            Reach::Open
        } else {
            ufw.map_or(Reach::Open, |st| parse::ufw_reach(st, l.port, "tcp"))
        };
        let label = format!(
            "{name} (tcp/{}) listens on {}",
            l.port,
            if l.addr.is_empty() { "*" } else { &l.addr }
        );
        how.insert(name.to_string(), (*fix).to_owned());
        if reach == Reach::Blocked {
            firewalled.push(format!("{label} — blocked by the firewall"));
        } else {
            exposed.push(format!(
                "{label} — reachable{}",
                if reach == Reach::Restricted {
                    " from some addresses"
                } else {
                    ""
                }
            ));
        }
    }
    let rec = "Make each service listen on 127.0.0.1 only (see how_to_fix in the details), then restart it. The panel and the sites reach them over loopback.";
    if !exposed.is_empty() {
        let mut items = exposed;
        items.extend(firewalled);
        return Ok(Outcome::fail(
            Severity::High,
            "Internal services are reachable from outside the server.",
            rec,
        )
        .items(items)
        .detail("how_to_fix", how));
    }
    if !firewalled.is_empty() {
        return Ok(Outcome::warn(
            Severity::Medium,
            "Internal services listen on public addresses; only the firewall keeps them private.",
            rec,
        )
        .items(firewalled)
        .detail("how_to_fix", how));
    }
    Ok(Outcome::pass(format!(
        "Databases, Redis, the PowerDNS API, Rspamd, ManageSieve, the panel backend and the terminal sessions listen on 127.0.0.1 only ({} checked).",
        plural(checked, "socket", "sockets")
    )))
}

async fn ftp_plain(ctx: &CheckupContext, probes: &Probes) -> CheckResult {
    let ftp = probes.ftp(ctx).await;
    if !ftp.installed {
        return Ok(Outcome::skipped("ProFTPD is not installed."));
    }
    if !ftp.ftp_enabled {
        return Ok(Outcome::pass(if ftp.sftp_enabled {
            "FTP is off; FTP accounts use SFTP (always encrypted).".to_owned()
        } else {
            "FTP and SFTP are off.".to_owned()
        }));
    }
    if ftp.allow_plain {
        return Ok(Outcome::fail(
            Severity::Medium,
            "FTP accounts may log in without encryption: passwords and files cross the network in clear text.",
            "Require TLS in /etc/proftpd/tls.conf (TLSRequired on), then systemctl reload proftpd. FTP clients then use FTPS (explicit TLS) on the same port, or SFTP.",
        ));
    }
    Ok(Outcome::pass(
        "FTP requires TLS (FTPS); plain FTP logins are refused.",
    ))
}

// ---------------------------------------------------------------------------
// Protection
// ---------------------------------------------------------------------------

/// Jails the installer sets up, and the file that defines each.
const EXPECTED_JAILS: &[(&str, &str)] = &[
    ("sshd", "/etc/fail2ban/jail.d/amira.local"),
    ("postfix-sasl", "/etc/fail2ban/jail.d/amira.local"),
    ("dovecot", "/etc/fail2ban/jail.d/amira.local"),
    ("amira-postfix-relay", "/etc/fail2ban/jail.d/amira.local"),
    ("amira-webmail", "/etc/fail2ban/jail.d/amira-webmail.conf"),
    ("proftpd", "/etc/fail2ban/jail.d/amira-ftp.local"),
];

/// The fix offered by `protection.fail2ban`.
pub fn fail2ban_fix() -> FixOffer {
    FixOffer::new(
        "fail2ban_restart",
        "Repair and restart fail2ban",
        "Validates the configuration with fail2ban-client -t, then enables the fail2ban service and restarts it. \
         Current bans are restored by fail2ban from its database. Nothing else changes. (A jail whose log file is \
         missing still needs that file: the panel upgrade creates it.)",
    )
}

async fn fail2ban() -> CheckResult {
    if !std::path::Path::new("/usr/bin/fail2ban-client").exists() {
        return Ok(Outcome::fail(
            Severity::High,
            "fail2ban is not installed: nothing blocks password guessing on SSH, mail and webmail.",
            "Install it (apt-get install fail2ban), then run the panel upgrade to write the panel's jails.",
        ));
    }
    let active = run("systemctl", &["is-active", "fail2ban"], 10)
        .await
        .map(|o| o.stdout.trim().to_owned())?;
    if active != "active" {
        return Ok(Outcome::fail(
            Severity::High,
            format!(
                "fail2ban is {active}: nothing blocks password guessing on SSH, mail and webmail."
            ),
            "Repair and restart it (the fix); if it still fails, see journalctl -u fail2ban.",
        )
        .with_fix(fail2ban_fix()));
    }
    let out = sudo(&["/usr/bin/fail2ban-client", "status"], 20).await?;
    if !out.ok() {
        return Err(format!(
            "fail2ban-client status failed: {}",
            out.first_error_line()
        ));
    }
    let running = parse::parse_jail_list(&out.stdout);
    let proftpd_installed = std::path::Path::new("/etc/proftpd/proftpd.conf").exists();
    let mut missing = Vec::new();
    let mut fixable = false;
    let mut no_file = Vec::new();
    let mut no_source = Vec::new();
    for (jail, file) in EXPECTED_JAILS {
        if *jail == "proftpd" && !proftpd_installed {
            continue;
        }
        if running.iter().any(|j| j == jail) {
            let st = sudo(&["/usr/bin/fail2ban-client", "status", jail], 15).await?;
            let info = parse::parse_jail_status(&st.stdout);
            if !info.has_source() {
                no_source.push(format!("{jail}: reads no log file"));
            } else if let Some(f) = info
                .file_list
                .iter()
                .find(|f| !std::path::Path::new(f).exists())
            {
                no_source.push(format!("{jail}: log file {f} does not exist"));
                fixable = true;
            }
            continue;
        }
        missing.push(format!("{jail} is not running"));
        if std::path::Path::new(file).exists() {
            fixable = true;
        } else {
            no_file.push(format!("{jail} ({file} is missing)"));
        }
    }
    if missing.is_empty() && no_source.is_empty() {
        return Ok(Outcome::pass(format!(
            "fail2ban is running with {}: {}.",
            plural(running.len(), "jail", "jails"),
            running.join(", ")
        )));
    }
    let mut items = missing;
    items.extend(no_source);
    let mut fix = fail2ban_fix();
    if !fixable {
        fix = fix.blocked(format!(
            "The jail definitions are missing: {}. Run the panel upgrade, which writes them again.",
            no_file.join(", ")
        ));
    }
    Ok(Outcome::fail(
        Severity::Medium,
        "Some of the panel's brute-force jails are not working.",
        "Repair and restart fail2ban (the fix). A jail whose definition file is missing comes back with the panel upgrade.",
    )
    .items(items)
    .detail("running_jails", &running)
    .with_fix(fix))
}

/// The fix offered by `protection.waf`.
pub fn waf_fix() -> FixOffer {
    FixOffer::new(
        "waf_enable",
        "Turn on the WAF",
        "Turns the web application firewall (ModSecurity with the OWASP Core Rule Set, nginx connector) on for every \
         website with the current paranoia level and rule exceptions, writes its configuration and reloads nginx \
         (no downtime). A web app that trips a rule may need an exception afterwards (Security → WAF Rules shows what \
         was blocked). Undo: Security → WAF Rules → turn it off.",
    )
}

/// What `protection.waf` says on MiraServe: there is no WAF engine there,
/// whatever the panel's WAF setting says (it was saved under Nginx). Never
/// a pass. Pure.
#[must_use]
pub fn waf_on_miraserve(setting_on: bool) -> Outcome {
    let was = if setting_on { " The WAF setting saved under Nginx is on, but nothing enforces it with MiraServe." } else { "" };
    Outcome::warn(
        Severity::Low,
        format!("No web application firewall: ModSecurity is not available with MiraServe (it runs only with Nginx).{was}"),
        "MiraServe's own protections stay on (the WordPress preset, address lists, Bot Protection rules). For ModSecurity with the OWASP Core Rule Set, switch the web server to Nginx (Admin → Web server); or accept this item.",
    )
}

async fn waf(ctx: &CheckupContext) -> CheckResult {
    if crate::services::webserver::is_miraserve() {
        let on = crate::services::modsecurity::get_config(&ctx.db).await.map(|c| c.enabled).unwrap_or(false);
        return Ok(waf_on_miraserve(on));
    }
    let cfg = crate::services::modsecurity::get_config(&ctx.db)
        .await
        .map_err(|e| e.to_string())?;
    let module = crate::services::modsecurity::module_available().await;
    if !cfg.enabled {
        let o = Outcome::fail(
            Severity::Medium,
            "The web application firewall (ModSecurity) is turned off.",
            "Turn it on (the fix, or Security → WAF Rules).",
        );
        return Ok(if module {
            o.with_fix(waf_fix())
        } else {
            o.with_fix(waf_fix().blocked(crate::services::modsecurity::MODULE_MISSING))
        });
    }
    if !module {
        return Ok(Outcome::fail(
            Severity::Medium,
            "The WAF is switched on in the panel, but nginx does not load the ModSecurity module.",
            "Install it (apt-get install libnginx-mod-http-modsecurity), then turn the WAF off and on again in Security → WAF Rules.",
        ));
    }
    // Websites switched off on their own (waf_domain_config):
    // counted, not hidden behind "every website".
    let off: Vec<String> = sqlx::query_scalar("SELECT d.domain FROM waf_domain_opt_outs o JOIN domains d ON d.id = o.domain_id ORDER BY d.domain")
        .fetch_all(&ctx.db)
        .await
        .unwrap_or_default();
    if off.is_empty() {
        return Ok(Outcome::pass(format!(
            "ModSecurity is on for every website (paranoia level {}).",
            cfg.paranoia_level
        )));
    }
    Ok(Outcome::pass(format!(
        "ModSecurity is on (paranoia level {}), except for {} website(s) switched off on their own: {}.",
        cfg.paranoia_level,
        off.len(),
        off.join(", ")
    )))
}

/// The fix offered by `protection.antivirus_definitions`.
pub fn clamav_fix() -> FixOffer {
    FixOffer::new(
        "clamav_update",
        "Update virus definitions now",
        "Enables and restarts the clamav-freshclam service, which downloads the latest virus definitions now and \
         then keeps them current every hour. Nothing else changes.",
    )
}

async fn antivirus_definitions() -> CheckResult {
    if !std::path::Path::new("/usr/bin/clamscan").exists() {
        return Ok(Outcome::warn(
            Severity::Low,
            "ClamAV is not installed, so malware scans cannot run.",
            "Install it from Security → Virus Scanner → Install ClamAV.",
        ));
    }
    let newest = ["daily.cld", "daily.cvd"]
        .iter()
        .filter_map(|f| file_age_days(&format!("/var/lib/clamav/{f}")))
        .min();
    let updater = run("systemctl", &["is-active", "clamav-freshclam"], 10)
        .await
        .map(|o| o.stdout.trim().to_owned())
        .unwrap_or_default();
    let Some(age) = newest else {
        return Ok(Outcome::fail(
            Severity::Medium,
            "ClamAV has no virus definitions (/var/lib/clamav/daily.cvd is missing): scans find nothing.",
            "Download them (the fix starts the definitions updater).",
        )
        .with_fix(clamav_fix()));
    };
    if age > 7 {
        return Ok(Outcome::fail(
            Severity::Medium,
            format!("The virus definitions are {age} days old (updater: {updater})."),
            "Restart the definitions updater (the fix). If it keeps failing, see journalctl -u clamav-freshclam (the mirrors may block the server's IP).",
        )
        .with_fix(clamav_fix()));
    }
    if updater != "active" {
        return Ok(Outcome::warn(
            Severity::Low,
            format!(
                "The definitions were updated {}, but the clamav-freshclam updater is {updater}, so they stop updating.",
                if age == 0 { "today".to_owned() } else { format!("{age} days ago") }
            ),
            "Start the updater (the fix).",
        )
        .with_fix(clamav_fix()));
    }
    Ok(Outcome::pass(if age == 0 {
        "Virus definitions were updated today.".to_owned()
    } else {
        format!(
            "Virus definitions are {} old and updating.",
            plural(usize::try_from(age).unwrap_or(0), "day", "days")
        )
    }))
}

async fn malware_scans(ctx: &CheckupContext) -> CheckResult {
    let schedules: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scan_schedules WHERE is_active")
        .fetch_one(&ctx.db)
        .await
        .map_err(db_err)?;
    let last: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT MAX(started_at) FROM virus_scans WHERE status = 'completed' AND scan_type <> 'upload'",
    )
    .fetch_one(&ctx.db)
    .await
    .map_err(db_err)?;
    let last_text = last.map_or_else(|| "never".to_owned(), ago);
    if schedules == 0 && last.is_none_or(|t| days_since(t) > 30) {
        return Ok(Outcome::warn(
            Severity::Low,
            format!("No malware scan is scheduled (last full scan: {last_text})."),
            "Security → Virus Scanner → Schedules: add a weekly scan of /home with quarantine on.",
        ));
    }
    if schedules == 0 {
        return Ok(Outcome::warn(
            Severity::Low,
            format!("No malware scan is scheduled; the last manual scan ran {last_text}."),
            "Security → Virus Scanner → Schedules: add a weekly scan of /home.",
        ));
    }
    Ok(Outcome::pass(format!(
        "{} active (last completed scan: {last_text}).",
        plural(
            usize::try_from(schedules).unwrap_or(0),
            "scan schedule is",
            "scan schedules are"
        )
    )))
}

async fn rootkit(ctx: &CheckupContext) -> CheckResult {
    let rows: Vec<(String, serde_json::Value, DateTime<Utc>)> = sqlx::query_as(
        "SELECT DISTINCT ON (scanner) scanner, findings, COALESCE(completed_at, started_at) \
         FROM rootkit_scans WHERE status = 'completed' ORDER BY scanner, id DESC",
    )
    .fetch_all(&ctx.db)
    .await
    .map_err(db_err)?;
    if rows.is_empty() {
        return Ok(Outcome::warn(
            Severity::Low,
            "No rootkit scan has completed yet.",
            "Run one from Security → Rootkit Scanner (the panel also runs rkhunter weekly).",
        ));
    }
    let newest = rows.iter().map(|r| r.2).max().unwrap_or_else(Utc::now);
    let mut suspicious = Vec::new();
    let mut review = Vec::new();
    let mut expected = 0;
    for (scanner, findings, _) in &rows {
        let lines: Vec<String> = findings
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let t = parse::triage_rootkit_findings(&lines);
        expected += t.expected;
        suspicious.extend(t.suspicious.into_iter().map(|l| format!("{scanner}: {l}")));
        review.extend(t.review.into_iter().map(|l| format!("{scanner}: {l}")));
    }
    let scanners: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    if !suspicious.is_empty() {
        return Ok(Outcome::fail(
            Severity::High,
            format!("The rootkit scan reported {} that may mean a compromise.", plural(suspicious.len(), "finding", "findings")),
            "Read the full report (Security → Rootkit Scanner). If a finding is real, treat the server as compromised: move the sites to a freshly installed server from backups and change every password. A false positive (a new legitimate program) can be accepted here with the reason.",
        )
        .items(cap(suspicious, 20))
        .detail("other_warnings_to_review", cap(review, 20))
        .detail("expected_warnings", expected));
    }
    if !review.is_empty() {
        return Ok(Outcome::warn(
            Severity::Medium,
            format!(
                "{} not explained by how an Amira server works ({} expected ones ignored).",
                plural(review.len(), "rootkit-scan warning is", "rootkit-scan warnings are"),
                expected
            ),
            "Review each warning (Security → Rootkit Scanner). After confirming changed files come from package updates, refresh rkhunter's baseline: sudo rkhunter --propupd",
        )
        .items(cap(review, 25)));
    }
    if days_since(newest) > 14 {
        return Ok(Outcome::warn(
            Severity::Low,
            format!("The last rootkit scan ran {} days ago.", days_since(newest)),
            "The panel runs rkhunter weekly; check that amira-solo is running, or run a scan from Security → Rootkit Scanner.",
        ));
    }
    Ok(Outcome::pass(format!(
        "{} clean ({} expected warnings about panel accounts, services and package updates ignored).",
        scanners.join(" and "),
        expected
    )))
}

async fn lynis(ctx: &CheckupContext) -> CheckResult {
    let row: Option<(Option<i32>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT hardening_index, COALESCE(completed_at, started_at) FROM lynis_audits \
         WHERE status = 'completed' ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(&ctx.db)
    .await
    .map_err(db_err)?;
    let Some((index, at)) = row else {
        return Ok(Outcome::warn(
            Severity::Low,
            "Lynis has not audited this server yet.",
            "Run an audit from Security → Lynis Audit (the panel also runs one weekly).",
        ));
    };
    let age = days_since(at);
    let index = index.unwrap_or(0);
    if index < 60 {
        return Ok(Outcome::warn(
            Severity::Medium,
            format!("The Lynis hardening index is {index} (below 60), measured {age} days ago."),
            "Work through the suggestions in Security → Lynis Audit, starting with the warnings; re-run the audit afterwards.",
        )
        .detail("hardening_index", index));
    }
    if age > 14 {
        return Ok(Outcome::warn(
            Severity::Low,
            format!("The last Lynis audit (index {index}) is {age} days old."),
            "The panel audits weekly; check that amira-solo runs, or start one from Security → Lynis Audit.",
        )
        .detail("hardening_index", index));
    }
    Ok(Outcome::pass(format!(
        "Lynis hardening index {index} ({}).",
        if age == 0 {
            "today".to_owned()
        } else {
            format!("{age} days ago")
        }
    ))
    .detail("hardening_index", index))
}

async fn rbl(ctx: &CheckupContext) -> CheckResult {
    let rows: Vec<(String, i32, i32, serde_json::Value)> = sqlx::query_as(
        "SELECT DISTINCT ON (ip_address) ip_address, listed_count, total_lists, listings FROM rbl_checks \
         WHERE checked_at >= NOW() - INTERVAL '7 days' ORDER BY ip_address, checked_at DESC",
    )
    .fetch_all(&ctx.db)
    .await
    .map_err(db_err)?;
    if rows.is_empty() {
        return Ok(Outcome::warn(
            Severity::Info,
            "The server's IP addresses have not been checked against spam blocklists in the last 7 days.",
            "Run a check from Security → RBL Monitor (the panel checks every 6 hours).",
        ));
    }
    let listed: Vec<String> = rows
        .iter()
        .filter(|r| r.1 > 0)
        .map(|(ip, n, total, listings)| {
            let names: Vec<String> = listings
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter(|l| {
                            l.get("listed")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(true)
                        })
                        .filter_map(|l| {
                            l.get("provider")
                                .or_else(|| l.get("rbl"))
                                .or_else(|| l.get("name"))
                                .and_then(|v| v.as_str())
                                .map(str::to_owned)
                        })
                        .collect()
                })
                .unwrap_or_default();
            format!(
                "{ip}: listed on {n} of {total}{}",
                if names.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", names.join(", "))
                }
            )
        })
        .collect();
    if listed.is_empty() {
        return Ok(Outcome::pass(format!(
            "{} checked, not listed.",
            plural(rows.len(), "IP address", "IP addresses")
        )));
    }
    Ok(Outcome::fail(
        Severity::High,
        format!("{} on spam blocklists.", plural(listed.len(), "IP address is", "IP addresses are")),
        "Find what sent spam first (Email Admin → Mail Queue and Delivery Logs: a hacked mailbox or a site's contact form), stop it, then request removal on each blocklist's website.",
    )
    .items(listed))
}

// ---------------------------------------------------------------------------
// Mail
// ---------------------------------------------------------------------------

/// SMTP conversation from this server's public address to its own port 25:
/// would it relay mail for a foreign domain from an outside address? Only
/// the envelope is sent (no DATA); the session ends with QUIT.
async fn relay_probe(ip: &str) -> Result<Option<String>, String> {
    let addr = if ip.contains(':') {
        format!("[{ip}]:25")
    } else {
        format!("{ip}:25")
    };
    let stream = tokio::time::timeout(
        Duration::from_secs(8),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| format!("connecting to {addr} timed out"))?
    .map_err(|e| format!("cannot connect to {addr}: {e}"))?;
    let (r, mut w) = stream.into_split();
    let mut r = BufReader::new(r);
    async fn reply(r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> Result<String, String> {
        loop {
            let mut line = String::new();
            let n = tokio::time::timeout(Duration::from_secs(20), r.read_line(&mut line))
                .await
                .map_err(|_| "the mail server stopped answering".to_owned())?
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("the mail server closed the connection".to_owned());
            }
            if line.as_bytes().get(3) != Some(&b'-') {
                return Ok(line.trim_end().to_owned());
            }
        }
    }
    async fn send(w: &mut tokio::net::tcp::OwnedWriteHalf, line: &str) -> Result<(), String> {
        w.write_all(format!("{line}\r\n").as_bytes())
            .await
            .map_err(|e| e.to_string())
    }
    let greeting = reply(&mut r).await?;
    if parse::smtp_code(&greeting) != Some(220) {
        return Err(format!("unexpected greeting: {greeting}"));
    }
    send(&mut w, "EHLO amira-security-checkup.invalid").await?;
    reply(&mut r).await?;
    send(&mut w, "MAIL FROM:<>").await?;
    let mail = reply(&mut r).await?;
    if parse::smtp_code(&mail) != Some(250) {
        let _ = send(&mut w, "QUIT").await;
        return Err(format!("MAIL FROM refused, test inconclusive: {mail}"));
    }
    send(&mut w, "RCPT TO:<relay-test@example.com>").await?;
    let rcpt = reply(&mut r).await?;
    let _ = send(&mut w, "RSET").await;
    let _ = send(&mut w, "QUIT").await;
    Ok(match parse::smtp_code(&rcpt) {
        Some(250 | 251) => Some(rcpt),
        _ => None,
    })
}

async fn open_relay(ctx: &CheckupContext) -> CheckResult {
    if !std::path::Path::new("/usr/sbin/postconf").exists() {
        return Ok(Outcome::skipped("Postfix is not installed."));
    }
    let mut values = Vec::new();
    for name in [
        "mynetworks",
        "smtpd_relay_restrictions",
        "smtpd_recipient_restrictions",
    ] {
        let out = run("/usr/sbin/postconf", &["-h", name], 10).await?;
        values.push(out.stdout.trim().to_owned());
    }
    let mut problems = parse::relay_config_problems(&values[0], &values[1], &values[2]);
    let mut probe_note = None;
    if let Some(ip) = ctx.server_ipv4.as_deref() {
        match relay_probe(ip).await {
            Ok(Some(reply)) => problems.push(format!(
                "a test from this server's public address {ip} was allowed to send to relay-test@example.com ({reply})"
            )),
            Ok(None) => probe_note = Some(format!("A test from {ip} to an outside address was refused, as it should be.")),
            Err(e) => probe_note = Some(format!("The live relay test from {ip} was inconclusive: {e}")),
        }
    }
    let o = if problems.is_empty() {
        Outcome::pass(format!(
            "Postfix only relays for itself and signed-in users. {}",
            probe_note.clone().unwrap_or_default()
        ))
    } else {
        Outcome::fail(
            Severity::Critical,
            "The mail server relays mail for anyone: spammers will use it and the server's IP will be blocklisted.",
            "Set mynetworks = 127.0.0.0/8 [::1]/128 and make sure smtpd_relay_restrictions ends with reject_unauth_destination (postconf -e …; postfix reload). Then check the mail queue for spam (Email Admin → Mail Queue).",
        )
        .items(problems)
    };
    Ok(o.detail("mynetworks", &values[0])
        .detail("smtpd_relay_restrictions", &values[1])
        .detail("live_test", probe_note))
}

async fn dig_txt(name: &str) -> Result<Vec<String>, String> {
    let out = run("dig", &["+short", "+time=3", "+tries=2", "TXT", name], 15).await?;
    Ok(parse::parse_dig_txt(&out.stdout))
}

async fn domain_auth(ctx: &CheckupContext) -> CheckResult {
    if run("dig", &["-v"], 5).await.is_err() {
        return Err("dig is not installed (apt-get install dnsutils)".to_owned());
    }
    let domains: Vec<(String, Option<String>)> = sqlx::query_as(
        r#"
        SELECT d.domain,
               (SELECT dk.selector FROM dkim_keys dk WHERE dk.domain_id = d.id ORDER BY dk.created_at DESC NULLS LAST LIMIT 1)
        FROM domains d
        WHERE d.status = 'active'
          AND (EXISTS (SELECT 1 FROM email_accounts ea WHERE ea.domain_id = d.id AND ea.is_active = TRUE)
               OR EXISTS (SELECT 1 FROM dkim_keys dk WHERE dk.domain_id = d.id))
        ORDER BY d.domain
        LIMIT 60
        "#,
    )
    .fetch_all(&ctx.db)
    .await
    .map_err(db_err)?;
    if domains.is_empty() {
        return Ok(Outcome::skipped(
            "No domain on this server has mailboxes or a DKIM key yet.",
        ));
    }
    let checked = domains.len();
    let results = bounded_join(
        6,
        domains.into_iter().map(|(domain, selector)| async move {
            let res = async {
                let apex = dig_txt(&domain).await?;
                let dmarc = dig_txt(&format!("_dmarc.{domain}")).await?;
                let dkim = match selector.as_deref() {
                    Some(s) => dig_txt(&format!("{s}._domainkey.{domain}")).await?,
                    None => Vec::new(),
                };
                Ok::<_, String>(parse::mail_auth(&apex, &dkim, &dmarc))
            }
            .await;
            (domain, res)
        }),
    )
    .await;
    let mut missing = Vec::new();
    let mut errors = Vec::new();
    for (domain, r) in results {
        match r {
            Ok(a) if a.missing().is_empty() => {}
            Ok(a) => missing.push(format!("{domain}: no {}", a.missing().join(", no "))),
            Err(e) => errors.push(format!("{domain}: {e}")),
        }
    }
    missing.sort();
    if missing.is_empty() && errors.is_empty() {
        return Ok(Outcome::pass(if checked == 1 {
            "The mail domain publishes SPF, DKIM and DMARC.".to_owned()
        } else {
            format!("All {checked} mail domains publish SPF, DKIM and DMARC.")
        }));
    }
    if missing.is_empty() {
        return Err(format!("DNS lookups failed: {}", errors.join("; ")));
    }
    Ok(Outcome::fail(
        Severity::Medium,
        format!("{} of {} {} missing mail authentication records.", missing.len(), plural(checked, "mail domain", "mail domains"), if missing.len() == 1 { "is" } else { "are" }),
        "Publish the records: Email Admin → DKIM Manager and the domain's DNS Zone Editor (the panel adds them for domains whose DNS it hosts or that are linked to Cloudflare; the MCP tool email_dns can fix them too). For DNS hosted elsewhere, copy the records to your DNS provider. Start DMARC with p=none and tighten it later.",
    )
    .items(cap(missing, 40))
    .detail("lookup_errors", errors))
}

/// The certificate a TLS service on 127.0.0.1:`port` presents for `sni`
/// (no verification: the point is to look at it).
async fn fetch_cert(port: u16, sni: &str) -> Result<Option<Vec<u8>>, String> {
    let addr = format!("127.0.0.1:{port}");
    let tcp = match tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    {
        Err(_) => return Err(format!("connecting to {addr} timed out")),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => return Ok(None),
        Ok(Err(e)) => return Err(format!("cannot connect to {addr}: {e}")),
        Ok(Ok(s)) => s,
    };
    let mut builder = tokio_native_tls::native_tls::TlsConnector::builder();
    builder
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true);
    let connector =
        tokio_native_tls::TlsConnector::from(builder.build().map_err(|e| e.to_string())?);
    let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, tcp))
        .await
        .map_err(|_| format!("TLS handshake with {addr} timed out"))?
        .map_err(|e| format!("TLS handshake with {addr} failed: {e}"))?;
    let cert = tls
        .get_ref()
        .peer_certificate()
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("{addr} presented no certificate"))?;
    Ok(Some(cert.to_der().map_err(|e| e.to_string())?))
}

/// (not_after, self-signed, DNS names) of a DER certificate.
fn cert_facts(der: &[u8]) -> Result<(DateTime<Utc>, bool, Vec<String>), String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| format!("cannot parse the certificate: {e}"))?;
    let not_after =
        DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0).unwrap_or_else(Utc::now);
    let self_signed = cert.subject() == cert.issuer();
    let names = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|n| match n {
                    x509_parser::extensions::GeneralName::DNSName(d) => Some((*d).to_owned()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    Ok((not_after, self_signed, names))
}

async fn mail_tls() -> CheckResult {
    let hostname = run("/usr/sbin/postconf", &["-h", "myhostname"], 10)
        .await
        .map(|o| o.stdout.trim().to_owned())
        .unwrap_or_default();
    let mut problems = Vec::new();
    let mut ok = Vec::new();
    let mut severity = Severity::Medium;
    let mut seen_any = false;
    for (port, service) in [
        (465_u16, "Postfix (SMTPS 465)"),
        (993, "Dovecot (IMAPS 993)"),
    ] {
        let der = match fetch_cert(port, "localhost").await {
            Ok(Some(d)) => d,
            Ok(None) => continue,
            Err(e) => {
                problems.push(format!("{service}: {e}"));
                continue;
            }
        };
        seen_any = true;
        let (not_after, self_signed, names) = cert_facts(&der)?;
        let days = days_until(not_after);
        if days < 0 {
            severity = Severity::Critical;
            problems.push(format!("{service}: certificate expired {} days ago", -days));
        } else if days < 14 {
            severity = severity.max(Severity::High);
            problems.push(format!("{service}: certificate expires in {days} days"));
        } else if self_signed {
            problems.push(format!("{service}: self-signed certificate"));
        } else if !hostname.is_empty() && !names_cover(&names, &hostname) {
            problems.push(format!(
                "{service}: certificate does not cover the mail hostname {hostname} (covers {})",
                names.join(", ")
            ));
        } else {
            ok.push(format!(
                "{service}: valid until {}",
                not_after.format("%Y-%m-%d")
            ));
        }
    }
    if !seen_any && problems.is_empty() {
        return Ok(Outcome::skipped("No mail service listens on 465 or 993."));
    }
    if problems.is_empty() {
        return Ok(Outcome::pass(format!("{}.", ok.join("; "))));
    }
    Ok(Outcome::fail(
        severity,
        "Mail clients get a certificate warning from this server.",
        "Postfix and Dovecot use the mail certificate the panel deploys (mail.<your domain>, from the setup wizard and the renewer). Renew it from SSL/TLS (or re-run the mail step of the setup wizard), then: systemctl reload postfix dovecot.",
    )
    .items(problems)
    .detail("mail_hostname", hostname))
}

// ---------------------------------------------------------------------------
// Hosting
// ---------------------------------------------------------------------------

async fn ssl_expiry(ctx: &CheckupContext) -> CheckResult {
    let rows: Vec<(String, DateTime<Utc>, Option<bool>)> = sqlx::query_as(
        "SELECT domain, ssl_expiry, ssl_auto_renew FROM domains \
         WHERE status = 'active' AND ssl_enabled AND ssl_expiry IS NOT NULL \
           AND ssl_expiry < NOW() + INTERVAL '14 days' ORDER BY ssl_expiry",
    )
    .fetch_all(&ctx.db)
    .await
    .map_err(db_err)?;
    if rows.is_empty() {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM domains WHERE status = 'active' AND ssl_enabled",
        )
        .fetch_one(&ctx.db)
        .await
        .map_err(db_err)?;
        return Ok(Outcome::pass(format!(
            "{} valid for more than 14 days.",
            plural(
                usize::try_from(n).unwrap_or(0),
                "site certificate is",
                "site certificates are"
            )
        )));
    }
    let expired = rows.iter().any(|r| r.1 < Utc::now());
    let items: Vec<String> = rows
        .iter()
        .map(|(d, t, auto)| {
            let days = days_until(*t);
            let when = if days < 0 {
                format!("expired {} days ago", -days)
            } else {
                format!("expires in {days} days")
            };
            format!(
                "{d}: {when}{}",
                if *auto == Some(false) {
                    " (auto-renew off)"
                } else {
                    ""
                }
            )
        })
        .collect();
    Ok(Outcome::fail(
        if expired { Severity::High } else { Severity::Medium },
        format!("{} expired or about to expire.", plural(rows.len(), "site certificate is", "site certificates are")),
        "Renewal starts 30 days before expiry, so these are failing: usually the domain's DNS no longer points at this server, or the site blocks /.well-known/acme-challenge/. Fix that, then renew from Domains → SSL. Remove domains that moved elsewhere.",
    )
    .items(cap(items, 40)))
}

async fn https(ctx: &CheckupContext) -> CheckResult {
    // Solo's nginx server blocks redirect HTTP to HTTPS as soon as a site
    // has a certificate (services::nginx), so only the certificate matters.
    let rows: Vec<(String, bool)> = sqlx::query_as(
        "SELECT domain, COALESCE(ssl_enabled, FALSE) FROM domains \
         WHERE status = 'active' ORDER BY domain",
    )
    .fetch_all(&ctx.db)
    .await
    .map_err(db_err)?;
    if rows.is_empty() {
        return Ok(Outcome::skipped("No websites yet."));
    }
    let items: Vec<String> = rows.iter().filter(|(_, ssl)| !ssl).map(|(d, _)| format!("{d}: no certificate")).collect();
    if items.is_empty() {
        return Ok(Outcome::pass(format!(
            "All {} use HTTPS (HTTP is redirected to it).",
            plural(rows.len(), "site", "sites")
        )));
    }
    Ok(Outcome::warn(
        Severity::Info,
        format!("{} of {} without a certificate.", items.len(), plural(rows.len(), "site is", "sites are")),
        "SSL/TLS → issue a free certificate for each (AutoSSL does it once the domain's DNS points here); HTTP then redirects to HTTPS by itself.",
    )
    .items(cap(items, 60)))
}

async fn php_eol(ctx: &CheckupContext) -> CheckResult {
    let rows: Vec<(String, i64, Vec<String>)> = sqlx::query_as(
        "SELECT php_version, COUNT(*), (array_agg(domain ORDER BY domain))[1:5] FROM domains \
         WHERE status = 'active' AND php_version IS NOT NULL AND php_version <> '' GROUP BY php_version ORDER BY php_version",
    )
    .fetch_all(&ctx.db)
    .await
    .map_err(db_err)?;
    let today = Utc::now().date_naive();
    let mut eol = Vec::new();
    let mut soon = Vec::new();
    for (version, n, sample) in &rows {
        let Some(end) = parse::php_end_of_life(version) else {
            continue;
        };
        let label = format!(
            "PHP {version} ({}: {}): {}{}",
            if end < today {
                "end of life"
            } else {
                "security support ends"
            },
            end.format("%Y-%m-%d"),
            plural(usize::try_from(*n).unwrap_or(0), "site", "sites"),
            if sample.is_empty() {
                String::new()
            } else {
                format!(" — {}", sample.join(", "))
            }
        );
        if end < today {
            eol.push(label);
        } else if (end - today).num_days() <= 90 {
            soon.push(label);
        }
    }
    if let Some(default) = setting(&ctx.db, "default_php_version").await {
        if parse::php_end_of_life(&default).is_some_and(|e| e < today) {
            eol.push(format!(
                "PHP {default} is the default for new sites (Settings → PHP)"
            ));
        }
    }
    let rec = "Switch these sites to PHP 8.3 or newer (Domains → the site → PHP version) and test them.";
    if !eol.is_empty() {
        let mut items = eol;
        items.extend(soon);
        return Ok(Outcome::fail(
            Severity::Medium,
            "Sites run PHP versions that no longer receive security fixes.",
            rec,
        )
        .items(items));
    }
    if !soon.is_empty() {
        return Ok(Outcome::warn(
            Severity::Low,
            "PHP versions in use reach their end of life within 90 days.",
            rec,
        )
        .items(soon));
    }
    Ok(Outcome::pass(if rows.is_empty() {
        "No site uses PHP yet.".to_owned()
    } else {
        format!(
            "Every PHP version in use is supported ({}).",
            rows.iter()
                .map(|r| r.0.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
    }))
}

/// World-writable files and folders in one account's websites, found as the
/// account itself (never as root in a tenant's tree). `(count, sample)`.
async fn world_writable_of(user: &str, home: &str) -> Result<(usize, Vec<String>), String> {
    let root = format!("{home}/public_html");
    let out = run(
        "sudo",
        &[
            "-n",
            "-u",
            user,
            "--",
            "/usr/bin/find",
            &root,
            "-xdev",
            "-perm",
            "-0002",
            "(",
            "-type",
            "f",
            "-o",
            "-type",
            "d",
            ")",
            "-print",
        ],
        25,
    )
    .await?;
    if sudo_refused(&out.stderr) {
        return Err(format!(
            "the panel may not run find as {user} (sudo rule missing — run the panel upgrade)"
        ));
    }
    let paths: Vec<String> = out
        .stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_owned)
        .collect();
    let n = paths.len();
    Ok((n, paths.into_iter().take(5).collect()))
}

async fn world_writable(ctx: &CheckupContext) -> CheckResult {
    let accounts: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT system_username, home_directory FROM accounts \
         WHERE status = 'active' AND system_username LIKE 'usr\\_%' ORDER BY system_username LIMIT 200",
    )
    .fetch_all(&ctx.db)
    .await
    .map_err(db_err)?;
    if accounts.is_empty() {
        return Ok(Outcome::skipped("No site users yet."));
    }
    let base = ctx.home_base.clone();
    let total = accounts.len();
    let results = bounded_join(
        4,
        accounts.into_iter().map(|(user, home)| {
            let home = home
                .filter(|h| h.starts_with('/'))
                .unwrap_or_else(|| format!("{base}/{user}"));
            async move {
                let r = if std::path::Path::new(&home).exists() {
                    world_writable_of(&user, home.trim_end_matches('/')).await
                } else {
                    Ok((0, Vec::new()))
                };
                (user, r)
            }
        }),
    )
    .await;
    let mut items = Vec::new();
    let mut errors = Vec::new();
    let mut count = 0;
    for (user, r) in results {
        match r {
            Ok((0, _)) => {}
            Ok((n, sample)) => {
                count += n;
                items.push(format!(
                    "{user}: {} ({}{})",
                    plural(n, "item", "items"),
                    sample.join(", "),
                    if n > sample.len() { ", …" } else { "" }
                ));
            }
            Err(e) => errors.push(format!("{user}: {e}")),
        }
    }
    items.sort();
    if items.is_empty() && !errors.is_empty() && errors.len() == total {
        return Err(errors.join("; "));
    }
    if items.is_empty() {
        return Ok(Outcome::pass(format!(
            "No world-writable files in the websites of {}.",
            plural(total, "account", "accounts")
        ))
        .detail("errors", errors));
    }
    Ok(Outcome::fail(
        Severity::Medium,
        format!("{} world-writable {} found in websites.", count, if count == 1 { "file or folder" } else { "files or folders" }),
        "Remove the world-write permission: files 644, folders 755 (File Manager → Permissions, or chmod o-w <path> as the account). Nothing needs it here: PHP runs as the site's own user.",
    )
    .items(cap(items, 40))
    .detail("errors", errors))
}

async fn backups(ctx: &CheckupContext) -> CheckResult {
    // Solo: the owner's own account has the sites, so it counts too.
    let without: Vec<String> = sqlx::query_scalar(
        "SELECT a.username FROM accounts a WHERE a.status = 'active' \
         AND a.created_at < NOW() - INTERVAL '2 days' \
         AND EXISTS (SELECT 1 FROM domains d WHERE d.account_id = a.id) \
         AND NOT EXISTS (SELECT 1 FROM backups b WHERE b.account_id = a.id AND b.status = 'completed' \
                         AND b.completed_at > NOW() - INTERVAL '7 days') ORDER BY a.username",
    )
    .fetch_all(&ctx.db)
    .await
    .map_err(db_err)?;
    let failed: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT a.username, b.error_message FROM backups b JOIN accounts a ON a.id = b.account_id \
         WHERE b.status = 'failed' AND b.created_at > NOW() - INTERVAL '7 days' ORDER BY b.created_at DESC LIMIT 20",
    )
    .fetch_all(&ctx.db)
    .await
    .map_err(db_err)?;
    let panel_last: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT MAX(completed_at) FROM panel_backups WHERE status = 'completed'",
    )
    .fetch_one(&ctx.db)
    .await
    .map_err(db_err)?;
    let installed_at: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT MIN(created_at) FROM accounts")
            .fetch_one(&ctx.db)
            .await
            .map_err(db_err)?;
    let mut items = Vec::new();
    let mut severity = None;
    if !without.is_empty() {
        severity = Some(Severity::Medium);
        items.push(format!(
            "no successful backup in 7 days: {}",
            cap(without.clone(), 15).join(", ")
        ));
    }
    if !failed.is_empty() {
        severity = severity.or(Some(Severity::Low));
        let mut seen = std::collections::BTreeSet::new();
        for (user, err) in &failed {
            if seen.insert(user.clone()) {
                items.push(format!(
                    "failed backup of {user}: {}",
                    err.as_deref()
                        .unwrap_or("no error recorded")
                        .chars()
                        .take(160)
                        .collect::<String>()
                ));
            }
        }
    }
    let panel_due = match panel_last {
        Some(t) => days_since(t) > 3,
        None => installed_at.is_some_and(|t| days_since(t) > 2),
    };
    if panel_due {
        severity = Some(severity.map_or(Severity::Medium, |s| s.max(Severity::Medium)));
        items.push(match panel_last {
            Some(t) => format!("the panel's own backup (database, configuration, certificates) last succeeded {} days ago", days_since(t)),
            None => "the panel's own backup (database, configuration, certificates) has never succeeded".to_owned(),
        });
    }
    let Some(severity) = severity else {
        return Ok(Outcome::pass(match panel_last {
            Some(t) => format!(
                "Every account with websites has a backup from the last 7 days; the panel backed itself up {}.",
                if days_since(t) == 0 { "today".to_owned() } else { format!("{} days ago", days_since(t)) }
            ),
            None => "Every account with websites has a backup from the last 7 days.".to_owned(),
        }));
    };
    let o = if without.is_empty() && !panel_due {
        Outcome::warn(severity, "Some backups failed in the last 7 days.", "")
    } else {
        Outcome::fail(severity, "Backups are missing or failing.", "")
    };
    Ok(Outcome {
        recommendation: "Check Backups for the errors (disk space and remote destinations are the usual causes) and make sure a schedule covers your sites (Backups → Schedules). The panel backs itself up daily to /opt/amira-solo/backups — see journalctl -u amira-solo | grep -i backup.".to_owned(),
        ..o
    }
    .items(items))
}

// ---------------------------------------------------------------------------
// Solo: Cloudflare Tunnel, nginx, PHP hardening, Auto-protect
// ---------------------------------------------------------------------------

async fn tunnel_connector(ctx: &CheckupContext) -> CheckResult {
    use crate::services::cloudflare_tunnel as tunnel;
    let Some(row) = tunnel::tunnel_row(&ctx.db).await.map_err(|e| e.to_string())? else {
        return Ok(Outcome::skipped("No Cloudflare Tunnel is set up on this server."));
    };
    let state = tunnel::cloudflared_state().await;
    let http = reqwest::Client::new();
    let (ready, conns) = tunnel::local_ready(&http).await;
    if state.service_active && ready == Some(true) {
        return Ok(Outcome::pass(format!(
            "cloudflared is connected to Cloudflare ({} connection(s), tunnel {}).",
            conns.unwrap_or(0),
            row.tunnel_name
        )));
    }
    let what = if !state.installed {
        "cloudflared is not installed".to_owned()
    } else if !state.service_active {
        format!("the {} service is not running", tunnel::SERVICE)
    } else {
        "cloudflared runs but has no connection to Cloudflare".to_owned()
    };
    Ok(Outcome::fail(
        if row.tunnel_only { Severity::Critical } else { Severity::High },
        format!(
            "The Cloudflare Tunnel connector is down: {what}. Hostnames served through the tunnel ({}) do not answer{}.",
            row.tunnel_name,
            if row.tunnel_only { " — and tunnel-only mode is on, so they are not reachable at all" } else { "" }
        ),
        "Cloudflare → Tunnel → Restart. If it stays down: journalctl -u amira-cloudflared (an outbound firewall must allow TCP/UDP 7844 to Cloudflare).",
    ))
}

async fn tunnel_origin_exposed(ctx: &CheckupContext, probes: &Probes) -> CheckResult {
    let Some(row) = crate::services::cloudflare_tunnel::tunnel_row(&ctx.db).await.map_err(|e| e.to_string())? else {
        return Ok(Outcome::skipped("No Cloudflare Tunnel is set up on this server."));
    };
    if !row.tunnel_only {
        return Ok(Outcome::skipped("Tunnel-only mode is off: the sites are meant to be reachable directly too."));
    }
    let st = probes.ufw().await.as_ref().map_err(Clone::clone)?;
    let mut open: Vec<String> = Vec::new();
    if !st.active {
        open.push("the firewall is off".to_owned());
    } else {
        let mut ports = vec![80u16, 443];
        if row.tunnel_only_panel {
            ports.push(3080);
        }
        for p in ports {
            if parse::ufw_reach(st, p, "tcp") != Reach::Blocked {
                open.push(format!("port {p}"));
            }
        }
    }
    if open.is_empty() {
        return Ok(Outcome::pass("Tunnel-only mode: the web ports are closed to direct connections."));
    }
    Ok(Outcome::fail(
        Severity::High,
        format!(
            "Tunnel-only mode is on, but the origin is reachable directly ({}): anyone who knows the server's address can bypass Cloudflare (and Cloudflare Access).",
            open.join(", ")
        ),
        "Cloudflare → Tunnel → turn tunnel-only mode off and on again (it re-closes the ports), or remove the allow rules in Security → Firewall.",
    )
    .items(open))
}

async fn nginx_config() -> CheckResult {
    if crate::services::webserver::is_miraserve() {
        return Ok(match crate::services::webserver::miraserve::test().await {
            Ok(()) => Outcome::pass("MiraServe accepts its configuration (miraserve check --strict --fs)."),
            Err(e) => Outcome::fail(
                Severity::High,
                "MiraServe refuses its configuration: changes to sites and certificates do not apply.",
                "Open Websites and fix the site named in the message, then run the check again.",
            )
            .items(vec![e.to_string().chars().take(300).collect()]),
        });
    }
    let out = sudo(&["nginx", "-t"], 30).await?;
    if out.ok() {
        return Ok(Outcome::pass("nginx accepts its configuration (nginx -t)."));
    }
    let errors: Vec<String> = out
        .stderr
        .lines()
        .chain(out.stdout.lines())
        .map(str::trim)
        .filter(|l| l.contains("[emerg]") || l.contains("[error]") || l.contains("failed"))
        .map(|l| l.chars().take(300).collect())
        .collect();
    Ok(Outcome::fail(
        Severity::High,
        "nginx refuses its configuration: changes to sites, certificates and blocks do not apply, and a restart would take every site down.",
        "Look at the error (the file and line are named), fix or remove that file — usually a hand-edited site config or an include in /etc/nginx/amira.d/<domain>/ — then run sudo nginx -t until it passes.",
    )
    .items(cap(if errors.is_empty() { vec![out.first_error_line()] } else { errors }, 10)))
}

/// Whether an nginx config text turns `server_tokens` off at http level.
#[must_use]
pub fn server_tokens_off(conf: &str) -> Option<bool> {
    let mut found = None;
    for line in conf.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some(v) = line.strip_prefix("server_tokens") {
            let v = v.trim().trim_end_matches(';').trim();
            found = Some(v == "off");
        }
    }
    found
}

async fn server_tokens() -> CheckResult {
    let mut texts = Vec::new();
    if let Ok(t) = tokio::fs::read_to_string("/etc/nginx/nginx.conf").await {
        texts.push(t);
    }
    if let Ok(mut dir) = tokio::fs::read_dir("/etc/nginx/conf.d").await {
        while let Ok(Some(e)) = dir.next_entry().await {
            if let Ok(t) = tokio::fs::read_to_string(e.path()).await {
                texts.push(t);
            }
        }
    }
    if texts.is_empty() {
        return Err("cannot read /etc/nginx/nginx.conf".to_owned());
    }
    let http_level = texts.iter().filter_map(|t| server_tokens_off(t)).next_back();
    Ok(match http_level {
        Some(true) => Outcome::pass("server_tokens off: error pages and headers do not show the nginx version."),
        _ => Outcome::warn(
            Severity::Low,
            "nginx shows its version in error pages and the Server header for anything outside the panel's sites (the panel's own server blocks hide it).",
            "Add server_tokens off; to the http block of /etc/nginx/nginx.conf, then sudo nginx -t && sudo systemctl reload nginx.",
        ),
    })
}

/// The fix offered by `web.php_hardening`.
pub fn php_hardening_fix() -> FixOffer {
    FixOffer::new(
        "php_harden",
        "Harden PHP for every account",
        "Turns PHP Hardening back on for the accounts listed: their PHP-FPM pools disable exec, shell_exec, system, \
         passthru, proc_open, popen and pcntl_exec, and PHP-FPM reloads. A few apps need those functions (Composer or \
         Artisan started from the web, some backup or PDF plugins); WP-CLI, Composer and cron jobs from the command \
         line are not affected. Undo: Security → PHP Hardening.",
    )
}

async fn php_hardening(ctx: &CheckupContext) -> CheckResult {
    let o = crate::services::php_hardening::overview(&ctx.db).await.map_err(|e| e.to_string())?;
    if o.accounts.is_empty() {
        return Ok(Outcome::skipped("No accounts with websites yet."));
    }
    let off: Vec<String> = o.accounts.iter().filter(|a| !a.php_hardened).map(|a| a.username.clone()).collect();
    if off.is_empty() {
        return Ok(Outcome::pass(format!(
            "PHP Hardening is on for {}: PHP cannot run system commands.",
            plural(o.accounts.len(), "account", "accounts")
        )));
    }
    Ok(Outcome::fail(
        Severity::High,
        format!("PHP Hardening is off for {}: their websites' PHP may run system commands — so may a web shell.", plural(off.len(), "account", "accounts")),
        "Turn it back on (the fix, or Security → PHP Hardening) unless an app there really needs those functions; accept the risk here with that reason if so.",
    )
    .items(off)
    .with_fix(php_hardening_fix()))
}

/// Bot Protection is not in the Community edition: nothing to check.
async fn bot_auto_protect(_ctx: &CheckupContext) -> CheckResult {
    Ok(Outcome::skipped("Bot Protection is part of Solo Full."))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_names() {
        let names = vec!["panel.example.com".to_owned(), "*.example.org".to_owned()];
        assert!(names_cover(&names, "panel.example.com"));
        assert!(names_cover(&names, "PANEL.example.com"));
        assert!(names_cover(&names, "mail.example.org"));
        assert!(!names_cover(&names, "a.b.example.org"));
        assert!(!names_cover(&names, "example.org"));
        assert!(!names_cover(&names, "mail.example.com"));
    }

    #[test]
    fn loopback_ranges() {
        assert_eq!(loopback_service(3306).map(|s| s.2), Some("MySQL"));
        assert_eq!(loopback_service(11333).map(|s| s.2), Some("Rspamd"));
        assert_eq!(
            loopback_service(10500).map(|s| s.2),
            Some("code-server session")
        );
        assert_eq!(loopback_service(13001).map(|s| s.2), Some("Docker app"));
        assert!(loopback_service(443).is_none());
        assert!(
            loopback_service(11000).is_none(),
            "the code editor's public listener"
        );
        assert_eq!(loopback_service(3090).map(|s| s.2), Some("Amira Solo backend"));
        assert!(loopback_service(3080).is_none(), "nginx's panel fallback listener is public");
        // No overlap with the ports the installer opens.
        for (p, _) in PANEL_TCP_PORTS {
            assert!(loopback_service(*p).is_none(), "{p}");
        }
    }

    #[test]
    fn capping_lists() {
        let v: Vec<String> = (0..5).map(|i| i.to_string()).collect();
        assert_eq!(cap(v.clone(), 10).len(), 5);
        let c = cap(v, 2);
        assert_eq!(c, vec!["0", "1", "… and 3 more"]);
    }

    #[test]
    fn fixes_are_blocked_without_a_root_key() {
        let none: Result<usize, String> = Ok(0);
        let some: Result<usize, String> = Ok(2);
        let unknown: Result<usize, String> = Err("x".into());
        assert!(!ssh_root_login_fix(&none).available);
        assert!(ssh_root_login_fix(&some).available);
        assert!(ssh_root_login_fix(&some).description.contains("2 keys"));
        assert!(!ssh_root_login_fix(&unknown).available);
        let mut s =
            parse::parse_sshd_t("permitrootlogin prohibit-password\npasswordauthentication yes\n");
        assert!(ssh_password_fix(&s, &some).available);
        assert!(!ssh_password_fix(&s, &none).available);
        s.permit_root_login = Some("no".into());
        assert!(
            !ssh_password_fix(&s, &some).available,
            "root cannot log in at all: no proof of a key login"
        );
    }

    #[test]
    fn every_offered_fix_exists() {
        for f in [
            unattended_upgrades_fix(),
            php_hardening_fix(),
            ssh_hardening_fix(),
            ufw_fix(&[22]),
            fail2ban_fix(),
            waf_fix(),
            clamav_fix(),
            ssh_root_login_fix(&Ok(1)),
            ssh_password_fix(&parse::parse_sshd_t("permitrootlogin yes\n"), &Ok(1)),
        ] {
            assert!(
                super::super::fixes::FIX_IDS.contains(&f.id.as_str()),
                "{}",
                f.id
            );
            assert!(f.description.len() > 60, "{}", f.id);
        }
    }

    #[test]
    fn the_catalogue_is_complete_and_unique() {
        let mut ids: Vec<&str> = CATALOG.iter().map(|d| d.id).collect();
        let n = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), n, "duplicate check id");
        for gone in ["panel.enforce_2fa", "panel.idle_timeout", "system.storage_volumes", "mail.gateways"] {
            assert!(find(gone).is_none(), "{gone} does not apply to Solo");
        }
        for solo in ["web.nginx_config", "web.server_tokens", "web.php_hardening", "protection.bot_auto_protect"] {
            assert!(find(solo).is_some(), "{solo}");
        }
        for d in CATALOG {
            let (cat, _) = d.id.split_once('.').unwrap();
            assert_eq!(cat, d.category, "{}", d.id);
            assert!(d.why.len() > 40, "{}", d.id);
        }
    }

    #[test]
    fn nginx_server_tokens() {
        assert_eq!(server_tokens_off("http {\n    server_tokens off;\n}"), Some(true));
        assert_eq!(server_tokens_off("http {\n    # server_tokens off;\n}"), None);
        assert_eq!(server_tokens_off("server_tokens off;\nserver_tokens on;"), Some(false));
    }

    #[test]
    fn solo_panel_ports_match_the_installer() {
        let ports: Vec<u16> = PANEL_TCP_PORTS.iter().map(|(p, _)| *p).collect();
        assert!(ports.contains(&3080) && !ports.contains(&3083));
        assert_eq!(CODE_EDITOR_PORTS, (11000, 11999));
    }
}

#[cfg(test)]
mod waf_miraserve_tests {
    use super::*;

    /// MiraServe has no WAF engine: the item never passes, whatever the
    /// setting saved under Nginx says, and offers no fix that would fail.
    #[test]
    fn the_waf_item_never_passes_on_miraserve() {
        for on in [false, true] {
            let o = waf_on_miraserve(on);
            assert_eq!(o.status, crate::services::security_checkup::Status::Warn, "{on}");
            assert!(o.finding.contains("not available with MiraServe"), "{}", o.finding);
            assert_eq!(o.finding.contains("saved under Nginx is on"), on);
            assert!(o.fix.is_none());
        }
    }
}
