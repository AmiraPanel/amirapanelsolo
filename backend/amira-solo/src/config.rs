use serde::Deserialize;
use std::fmt;
use std::path::Path;

/// Top-level panel configuration, loaded from TOML.
#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub jwt: JwtConfig,
    #[serde(default)]
    pub paths: PathsConfig,
    #[serde(default)]
    pub ssl: Option<SslConfig>,
    pub dns: Option<DnsConfig>,
    pub email: Option<EmailConfig>,
    pub mysql: Option<MysqlConfig>,
    pub postgres_user: Option<PostgresUserConfig>,
    pub terminal: Option<TerminalConfig>,
    #[serde(default)]
    pub security: SecurityConfig,
    pub backups: Option<BackupConfig>,
    pub redis: Option<RedisConfig>,
    /// Built-in webmail (`[webmail]`). Optional: when the section is missing,
    /// has no master password, or cannot be parsed, the webmail API answers
    /// 503 and the rest of the panel runs normally.
    #[serde(default, deserialize_with = "deserialize_webmail_lenient")]
    pub webmail: Option<WebmailConfig>,
    // Read by the Solo Full email marketing sender.
    #[serde(default)]
    #[cfg_attr(not(feature = "full"), allow(dead_code))]
    pub panel: PanelConfig,
    /// Which web server the panel drives (`[web] server = "nginx"`). A
    /// missing section means Nginx: nothing changes for existing installs.
    #[serde(default)]
    pub web: WebConfig,
}

/// The web server in front of the sites and the panel.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum WebServerKind {
    /// Nginx — the released product.
    #[default]
    Nginx,
    /// MiraServe — STAGING variant (docs/MIRASERVE.md).
    Miraserve,
}

/// `[web]`.
#[derive(Debug, Deserialize, Clone, Default)]
pub struct WebConfig {
    #[serde(default)]
    pub server: WebServerKind,
    /// `[web.miraserve]` — read only when `server = "miraserve"`.
    #[serde(default)]
    pub miraserve: MiraserveConfig,
}

/// `[web.miraserve]`: where MiraServe lives and how the panel talks to it.
#[derive(Debug, Deserialize, Clone)]
#[serde(default)]
pub struct MiraserveConfig {
    pub binary: String,
    /// The one KDL file. Its folder is writable by the panel user and
    /// readable by the MiraServe user (installer/solo/lib/miraserve.sh).
    pub config_path: String,
    pub pid_file: String,
    /// systemd unit restarted when a start-only setting changes.
    pub unit: String,
    /// `check` and `reload` run as this user through `sudo -n -u`. Empty:
    /// run them directly (tests).
    pub run_as: String,
    /// The panel's own records: one JSON file per site (its "sites-available").
    pub state_dir: String,
    /// Folder with the `index.html` shown for a suspended account.
    pub suspended_root: String,
    /// Folder holding `.well-known/acme-challenge/` for the panel's ACME
    /// client; `[ssl] acme_challenge_dir` must be that sub-folder.
    pub acme_webroot: String,
    /// The panel's frontend build.
    pub frontend_dir: String,
    /// Certificate for every name without its own: the install's
    /// self-signed one (the placeholder of a new site).
    pub default_cert: String,
    pub default_key: String,
    /// MiraServe's Landlock sandbox, with the read/socket trees below.
    pub landlock: bool,
    /// Folders readable from the start (sites, certificates, panel files).
    pub read_trees: Vec<String>,
    /// Folders whose sockets may be used (PHP-FPM).
    pub socket_trees: Vec<String>,
    /// Also listen for HTTP/3 on UDP 443. **Off by default** (a measurement
    /// showed the editor at 56 s over HTTP/3 against 5 s over HTTP/2 on the
    /// public path, unexplained). To switch it on: `http3 = true` here, then
    /// `ufw allow 443/udp` (the installer opens the port only when this is
    /// on) and restart the panel — changing a listener restarts MiraServe
    /// at the next panel start.
    pub http3: bool,
    /// Slowest response a client may read at, in BYTES per second (the
    /// name is MiraServe's; it is not bits). Below it MiraServe closes the
    /// connection, so a client that stops reading cannot hold it for
    /// minutes. 2048 = 2 KB/s: a visitor on a very slow mobile link still
    /// finishes a download. (16384 — 16 KB/s — cut real visitors at 3 and
    /// 9 KB/s.)
    pub min_response_rate_bps: u32,
    /// Accept TLS 1.2 as well as 1.3 (old clients; TLS 1.3 stays preferred).
    pub tls12: bool,
    /// Panel-owned copies of the sites' custom error pages. MiraServe reads
    /// these, never a file inside an account's home.
    pub error_pages_dir: String,
    /// Root helper that copies a certificate and its key into `cert_dir`
    /// (installer/solo/lib/miraserve-cert.py). Nothing is ever granted on the
    /// panel's own files.
    pub cert_helper: String,
    /// Root-owned folder (root:miraserve 0750) with the copies MiraServe
    /// reads: `<cert_dir>/<site>/g<time>/fullchain.pem` and `privkey.pem` (one
    /// generation per copy, named by the helper).
    pub cert_dir: String,
    /// MiraServe's log file (`--log-file` in the unit), read by the panel
    /// for per-site statistics. Empty: statistics stay off.
    pub access_log: String,
    /// Where the panel writes one access log per site, in the format of the
    /// Nginx product, for every reader the panel already has.
    pub site_log_dir: String,
    /// Extra HTTPS port the panel answers on (the installer's PANEL_PORT).
    pub panel_port: Option<u16>,
    /// Names the panel answers on besides its hostname: the server's IP
    /// addresses, so `https://<ip>` works before a hostname is set.
    pub panel_hosts: Vec<String>,
    /// Largest upload, MiB (one limit for every site; MiraServe allows 1024).
    pub max_body_mb: u64,
    /// Visitor address lists (`access`) and the whole-site password
    /// (`basic-auth`) are ON with MiraServe 0.1.0 or later (owner decision:
    /// the release waited for them) when the installed binary takes them
    /// (its feature probe). `access_auth = false` is the emergency
    /// off-switch: both answer 422 "not available on MiraServe yet" again.
    pub access_auth: bool,
    /// Before MiraServe 0.1.0 (its release candidates) both stay off unless
    /// this is on (test servers only). Ignored from 0.1.0 on.
    pub experimental_access_auth: bool,
    /// `owner-dir "/home/<user>"` on tenant PHP sites: automatic when the
    /// installed MiraServe takes both owner-dir and the server-level
    /// `acme-webroot` (0.1.2 does). Set to true, it is REQUIRED:
    /// with a binary that cannot combine the two the configuration is not
    /// written at all (409; never served without owner-dir — the per-site
    /// ACME route's root is outside the account).
    #[serde(default)]
    pub owner_dir: bool,
    /// Address lists (MiraServe 0.1.11 `deny-list`): the IP blocklists and
    /// Bot Protection's address blocks as files under /etc/miraserve/lists,
    /// User-Agent / Referer / path blocks as labelled rewrite rules. ON when
    /// the installed binary has `deny-list` on its `features:` line.
    /// `deny_lists = false` is the kill switch: those pages answer 422 "not
    /// available with MiraServe" again (nothing half-enforced).
    pub deny_lists: bool,
}

impl Default for MiraserveConfig {
    fn default() -> Self {
        Self {
            binary: "/usr/local/bin/miraserve".to_owned(),
            config_path: "/etc/miraserve/conf/miraserve.kdl".to_owned(),
            pid_file: "/run/miraserve/miraserve.pid".to_owned(),
            unit: "miraserve".to_owned(),
            run_as: "miraserve".to_owned(),
            state_dir: "/opt/amira-solo/miraserve".to_owned(),
            suspended_root: "/opt/amira-solo/web/suspended".to_owned(),
            acme_webroot: "/opt/amira-solo/acme-webroot".to_owned(),
            frontend_dir: "/opt/amira-solo/frontend".to_owned(),
            default_cert: "/opt/amira-solo/ssl/panel.crt".to_owned(),
            default_key: "/opt/amira-solo/ssl/panel.key".to_owned(),
            landlock: true,
            read_trees: vec![
                "/home".to_owned(),
                "/var/lib/amira-solo-certs".to_owned(),
                "/opt/amira-solo/frontend".to_owned(),
                "/opt/amira-solo/web".to_owned(),
                "/opt/amira-solo/acme-webroot".to_owned(),
            ],
            socket_trees: vec!["/run/php".to_owned()],
            http3: false,
            min_response_rate_bps: 2_048,
            tls12: true,
            error_pages_dir: "/opt/amira-solo/web/error-pages".to_owned(),
            cert_helper: "/usr/local/lib/amira-solo/miraserve-cert".to_owned(),
            cert_dir: "/var/lib/amira-solo-certs".to_owned(),
            access_log: "/var/log/miraserve/access.log".to_owned(),
            site_log_dir: "/var/log/miraserve-sites".to_owned(),
            panel_port: None,
            panel_hosts: Vec::new(),
            max_body_mb: 512,
            access_auth: true,
            experimental_access_auth: false,
            owner_dir: false,
            deny_lists: true,
        }
    }
}

/// Panel-level configuration (base URL for tracking links, etc.).
#[derive(Debug, Deserialize, Clone)]
pub struct PanelConfig {
    #[serde(default = "default_panel_base_url")]
    #[cfg_attr(not(feature = "full"), allow(dead_code))]
    pub base_url: String,
    /// The panel's own HTTPS port besides 443 (`[panel] port`, the installer
    /// writes 3080). MiraServe listens on it when `[web.miraserve]
    /// panel_port` is not set — a switch converts the sites before that
    /// section is written, and MiraServe must listen on it from its first start.
    #[serde(default)]
    pub port: Option<u16>,
}

impl Default for PanelConfig {
    fn default() -> Self {
        Self {
            base_url: default_panel_base_url(),
            port: None,
        }
    }
}

fn default_panel_base_url() -> String {
    "https://localhost".to_owned()
}

/// Terminal and code-server session configuration.
#[derive(Debug, Deserialize, Clone)]
pub struct TerminalConfig {
    /// Path to ttyd binary.
    #[serde(default = "default_ttyd_path")]
    pub ttyd_path: String,
    /// Path to code-server binary.
    #[serde(default = "default_code_server_path")]
    pub code_server_path: String,
    /// Start of port range for terminal sessions.
    #[serde(default = "default_port_range_start")]
    pub port_range_start: u16,
    /// End of port range for terminal sessions.
    #[serde(default = "default_port_range_end")]
    pub port_range_end: u16,
    /// Session lifetime in seconds (default: 8 hours).
    #[serde(default = "default_session_lifetime")]
    pub session_lifetime_secs: u64,
    /// Maximum concurrent sessions per account.
    #[serde(default = "default_max_sessions_per_account")]
    pub max_sessions_per_account: i32,
    /// Domain for code-server HTTPS.
    pub code_server_domain: Option<String>,
    /// Path to TLS certificate for code-server.
    pub code_server_cert: Option<String>,
    /// Path to TLS private key for code-server.
    pub code_server_cert_key: Option<String>,
    /// Enable bubblewrap (bwrap) filesystem sandboxing for terminal sessions.
    #[serde(default = "default_sandbox_enabled")]
    pub sandbox_enabled: bool,
    /// Path to the bubblewrap binary.
    #[serde(default = "default_bwrap_path")]
    pub bwrap_path: String,
    /// Shared read-only extensions directory for code-server.
    #[serde(default = "default_shared_extensions_dir")]
    pub shared_extensions_dir: Option<String>,
    /// SSL certificate for terminal session Nginx reverse proxy.
    /// When set (with `proxy_ssl_key`), Nginx proxies use HTTPS.
    pub proxy_ssl_cert: Option<String>,
    /// SSL private key for terminal session Nginx reverse proxy.
    pub proxy_ssl_key: Option<String>,
}

/// MySQL server configuration for managing client databases.
#[derive(Deserialize, Clone)]
pub struct MysqlConfig {
    #[serde(default = "default_mysql_host")]
    pub host: String,
    #[serde(default = "default_mysql_port")]
    pub port: u16,
    #[serde(default = "default_mysql_root_user")]
    pub root_user: String,
    pub root_password: String,
}

impl fmt::Debug for MysqlConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MysqlConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("root_user", &self.root_user)
            .field("root_password", &"[REDACTED]")
            .finish()
    }
}

/// PostgreSQL user instance configuration for managing client databases.
#[derive(Deserialize, Clone)]
pub struct PostgresUserConfig {
    #[serde(default = "default_pg_user_host")]
    pub host: String,
    #[serde(default = "default_pg_user_port")]
    pub port: u16,
    #[serde(default = "default_pg_user_admin")]
    pub admin_user: String,
    pub admin_password: String,
}

impl fmt::Debug for PostgresUserConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresUserConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("admin_user", &self.admin_user)
            .field("admin_password", &"[REDACTED]")
            .finish()
    }
}

/// Email system configuration.
#[derive(Debug, Deserialize, Clone)]
pub struct EmailConfig {
    #[serde(default = "default_virtual_domains_map")]
    pub virtual_domains_map: String,
    #[serde(default = "default_virtual_mailbox_maps")]
    pub virtual_mailbox_maps: String,
    #[serde(default = "default_virtual_alias_maps")]
    pub virtual_alias_maps: String,
    #[serde(default = "default_dovecot_users_file")]
    pub dovecot_users_file: String,
    #[serde(default = "default_mail_base_dir")]
    pub mail_base_dir: String,
    #[serde(default = "default_dkim_key_dir")]
    pub dkim_key_dir: String,
    // Read by the Solo Full email IP pool (Postfix sender routing).
    #[serde(default = "default_master_cf")]
    #[cfg_attr(not(feature = "full"), allow(dead_code))]
    pub master_cf: String,
    #[serde(default = "default_sender_transport_maps")]
    #[cfg_attr(not(feature = "full"), allow(dead_code))]
    pub sender_transport_maps: String,
}

impl Default for EmailConfig {
    fn default() -> Self {
        Self {
            virtual_domains_map: default_virtual_domains_map(),
            virtual_mailbox_maps: default_virtual_mailbox_maps(),
            virtual_alias_maps: default_virtual_alias_maps(),
            dovecot_users_file: default_dovecot_users_file(),
            mail_base_dir: default_mail_base_dir(),
            dkim_key_dir: default_dkim_key_dir(),
            master_cf: default_master_cf(),
            sender_transport_maps: default_sender_transport_maps(),
        }
    }
}

/// Built-in webmail configuration (`[webmail]` in solo.toml).
///
/// The panel never stores mailbox passwords: after the user's password is
/// checked once with an IMAP LOGIN, every IMAP, ManageSieve and submission
/// connection logs in as `<mailbox>*<master_user>` with `master_password`
/// (Dovecot master passdb, `auth_master_user_separator = *`).
#[derive(Deserialize, Clone)]
pub struct WebmailConfig {
    /// Dovecot master user name (default: `amira-webmail`).
    #[serde(default = "default_webmail_master_user")]
    pub master_user: String,
    /// Dovecot master user password. Empty means webmail is not configured.
    #[serde(default)]
    pub master_password: String,
    /// IMAP host (default: 127.0.0.1).
    #[serde(default = "default_loopback_host")]
    pub imap_host: String,
    /// IMAP port, plain + STARTTLS (default: 143).
    #[serde(default = "default_webmail_imap_port")]
    pub imap_port: u16,
    /// Submission host (default: 127.0.0.1).
    #[serde(default = "default_loopback_host")]
    pub smtp_host: String,
    /// Submission port, STARTTLS (default: 587).
    #[serde(default = "default_webmail_smtp_port")]
    pub smtp_port: u16,
    /// ManageSieve host (default: 127.0.0.1).
    #[serde(default = "default_loopback_host")]
    pub sieve_host: String,
    /// ManageSieve port (default: 4190).
    #[serde(default = "default_webmail_sieve_port")]
    pub sieve_port: u16,
    /// Where compose uploads are kept, one folder per session
    /// (default: /opt/amira-solo/data/webmail-uploads).
    #[serde(default = "default_webmail_upload_dir")]
    pub upload_dir: String,
    /// Image proxy disk cache (default: /opt/amira-solo/data/webmail-image-cache).
    #[serde(default = "default_webmail_image_cache_dir")]
    pub image_cache_dir: String,
    /// A session ends after this many seconds without a request (default: 8 h).
    #[serde(default = "default_webmail_session_idle_secs")]
    pub session_idle_secs: u64,
    /// A session ends this many seconds after login (default: 30 days).
    #[serde(default = "default_webmail_session_absolute_secs")]
    pub session_absolute_secs: u64,
    /// Server-wide cap on IMAP connections held by webmail (default: 200).
    #[serde(default = "default_webmail_max_imap_connections")]
    pub max_imap_connections: usize,
    /// Server-wide cap on IMAP IDLE connections behind open SSE streams (default: 100).
    #[serde(default = "default_webmail_max_idle_connections")]
    pub max_idle_connections: usize,
    /// Messages one mailbox may send per hour through webmail (default: 200).
    #[serde(default = "default_webmail_send_limit_per_hour")]
    pub send_limit_per_hour: u32,
}

impl WebmailConfig {
    /// True when the master credentials needed for every mailbox connection are set.
    pub fn is_usable(&self) -> bool {
        !self.master_user.trim().is_empty() && !self.master_password.is_empty()
    }
}

impl fmt::Debug for WebmailConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebmailConfig")
            .field("master_user", &self.master_user)
            .field("master_password", &"[REDACTED]")
            .field("imap", &format_args!("{}:{}", self.imap_host, self.imap_port))
            .field("smtp", &format_args!("{}:{}", self.smtp_host, self.smtp_port))
            .field("sieve", &format_args!("{}:{}", self.sieve_host, self.sieve_port))
            .field("upload_dir", &self.upload_dir)
            .field("image_cache_dir", &self.image_cache_dir)
            .field("session_idle_secs", &self.session_idle_secs)
            .field("session_absolute_secs", &self.session_absolute_secs)
            .field("max_imap_connections", &self.max_imap_connections)
            .field("max_idle_connections", &self.max_idle_connections)
            .field("send_limit_per_hour", &self.send_limit_per_hour)
            .finish()
    }
}

/// A broken `[webmail]` section must not keep the panel from starting: it
/// is logged and webmail stays off.
fn deserialize_webmail_lenient<'de, D>(deserializer: D) -> Result<Option<WebmailConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<toml::Value>::deserialize(deserializer)?;
    let Some(value) = value else { return Ok(None) };
    match value.try_into::<WebmailConfig>() {
        Ok(cfg) => Ok(Some(cfg)),
        Err(e) => {
            tracing::error!(error = %e, "[webmail] section in solo.toml is invalid; webmail is disabled");
            Ok(None)
        }
    }
}

fn default_webmail_master_user() -> String {
    "amira-webmail".to_owned()
}
fn default_loopback_host() -> String {
    "127.0.0.1".to_owned()
}
fn default_webmail_imap_port() -> u16 {
    143
}
fn default_webmail_smtp_port() -> u16 {
    587
}
fn default_webmail_sieve_port() -> u16 {
    4190
}
fn default_webmail_upload_dir() -> String {
    "/opt/amira-solo/data/webmail-uploads".to_owned()
}
fn default_webmail_image_cache_dir() -> String {
    "/opt/amira-solo/data/webmail-image-cache".to_owned()
}
fn default_webmail_session_idle_secs() -> u64 {
    8 * 3600
}
fn default_webmail_session_absolute_secs() -> u64 {
    30 * 24 * 3600
}
fn default_webmail_max_imap_connections() -> usize {
    200
}
fn default_webmail_max_idle_connections() -> usize {
    100
}
fn default_webmail_send_limit_per_hour() -> u32 {
    200
}

/// Security settings.
#[derive(Debug, Deserialize, Clone)]
pub struct SecurityConfig {
    #[serde(default = "default_max_login_attempts")]
    pub max_login_attempts: i32,
    #[serde(default = "default_lockout_minutes")]
    pub lockout_minutes: i64,
    #[serde(default = "default_clamscan_path")]
    pub clamscan_path: String,
    #[serde(default = "default_quarantine_dir")]
    pub quarantine_dir: String,
    #[serde(default = "default_lynis_path")]
    pub lynis_path: String,
    #[serde(default = "default_rkhunter_path")]
    pub rkhunter_path: String,
    #[serde(default = "default_chkrootkit_path")]
    pub chkrootkit_path: String,
    #[serde(default = "default_server_ips")]
    pub server_ips: Vec<String>,
    #[serde(default)]
    pub waf_enabled: bool,
    /// Whether a background task watches for suspicious processes (miners,
    /// reverse shells, long-running CPU hogs). On by default, as in Pro: off,
    /// the "Suspicious process" alerts only fired while the Process Monitor
    /// page was open. One `ps aux` every 30 s; each process is alerted once.
    #[serde(default = "default_true")]
    pub process_monitor_enabled: bool,
    #[serde(default = "default_process_monitor_interval")]
    pub process_monitor_interval_secs: u64,
    #[serde(default = "default_security_scan_timeout")]
    pub lynis_timeout_secs: u64,
    #[serde(default = "default_security_scan_timeout")]
    pub rootkit_timeout_secs: u64,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            max_login_attempts: default_max_login_attempts(),
            lockout_minutes: default_lockout_minutes(),
            clamscan_path: default_clamscan_path(),
            quarantine_dir: default_quarantine_dir(),
            lynis_path: default_lynis_path(),
            rkhunter_path: default_rkhunter_path(),
            chkrootkit_path: default_chkrootkit_path(),
            server_ips: default_server_ips(),
            waf_enabled: false,
            process_monitor_enabled: true,
            process_monitor_interval_secs: default_process_monitor_interval(),
            lynis_timeout_secs: default_security_scan_timeout(),
            rootkit_timeout_secs: default_security_scan_timeout(),
        }
    }
}

/// Backup configuration.
#[derive(Deserialize, Clone)]
pub struct BackupConfig {
    #[serde(default = "default_backup_dir")]
    pub backup_dir: String,
    #[serde(default)]
    pub encryption_key: Option<String>,
}

impl fmt::Debug for BackupConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupConfig")
            .field("backup_dir", &self.backup_dir)
            .field("encryption_key", &"[REDACTED]")
            .finish()
    }
}

/// Redis server configuration.
#[derive(Deserialize, Clone)]
pub struct RedisConfig {
    #[serde(default = "default_redis_host")]
    pub host: String,
    #[serde(default = "default_redis_port")]
    pub port: u16,
    pub password: Option<String>,
}

impl RedisConfig {
    pub fn effective_password(&self) -> Option<&str> {
        self.password.as_deref().filter(|p| !p.is_empty())
    }
}

impl fmt::Debug for RedisConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

fn default_redis_host() -> String {
    "127.0.0.1".to_owned()
}

const fn default_redis_port() -> u16 {
    6379
}

fn default_backup_dir() -> String {
    "/opt/amira-solo/backups".to_owned()
}

/// An optional string where blank (or whitespace) means "not set".
fn deserialize_blank_as_none<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value: Option<String> = Option::deserialize(deserializer)?;
    Ok(value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()))
}

/// SSL / ACME certificate management settings.
#[derive(Debug, Deserialize, Clone)]
pub struct SslConfig {
    #[serde(default = "default_acme_directory")]
    pub acme_directory_url: String,
    #[serde(default = "default_cert_base_dir")]
    pub cert_base_dir: String,
    #[serde(default = "default_acme_challenge_dir")]
    pub acme_challenge_dir: String,
    /// Blank reads as `None` (the ACME account is then created without a
    /// contact address).
    #[serde(default, deserialize_with = "deserialize_blank_as_none")]
    pub acme_contact_email: Option<String>,
    #[serde(default = "default_renewal_interval")]
    pub renewal_check_interval_hours: u64,
    /// Upper bound, in days, of how early a certificate renews: the lead is
    /// a third of its lifetime, at most this many days (ssl_renewer).
    #[serde(default = "default_renewal_days")]
    pub renewal_days_before_expiry: u64,
    /// Key type of the certificates the panel's ACME client orders.
    #[serde(default)]
    pub leaf_key_type: LeafKeyType,
}

/// `[ssl] leaf_key_type`: `"p384"` (default) or `"p256"`. Any other value
/// fails config loading ("unknown variant ..., expected `p384` or `p256`").
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum LeafKeyType {
    /// ECDSA P-384 with SHA-384 (Let's Encrypt's recommendation).
    #[default]
    P384,
    /// ECDSA P-256 with SHA-256 (the key type of earlier releases).
    P256,
}

/// PowerDNS integration settings.
#[derive(Deserialize, Clone)]
pub struct DnsConfig {
    #[serde(default = "default_pdns_api_url")]
    pub powerdns_api_url: String,
    pub powerdns_api_key: String,
    #[serde(default = "default_nameservers")]
    pub nameservers: Vec<String>,
    pub server_ipv4: String,
    /// The installer writes `server_ipv6 = ""` on IPv4-only servers; that
    /// reads as `None`, or zones would be created with an empty AAAA record
    /// (PowerDNS rejects the whole zone).
    #[serde(default, deserialize_with = "deserialize_blank_as_none")]
    pub server_ipv6: Option<String>,
    #[serde(default)]
    pub server_hostname: Option<String>,
}

impl fmt::Debug for DnsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsConfig")
            .field("powerdns_api_url", &self.powerdns_api_url)
            .field("powerdns_api_key", &"[REDACTED]")
            .field("nameservers", &self.nameservers)
            .field("server_ipv4", &self.server_ipv4)
            .field("server_ipv6", &self.server_ipv6)
            .finish()
    }
}

/// Filesystem paths used by the panel (Nginx-based).
#[derive(Debug, Deserialize, Clone)]
pub struct PathsConfig {
    /// Base directory for user home directories.
    #[serde(default = "default_home_base")]
    pub home_base: String,
    /// Nginx configuration directory.
    #[serde(default = "default_nginx_conf_dir")]
    pub nginx_conf_dir: String,
    /// Nginx sites-available directory.
    #[serde(default = "default_nginx_sites_available")]
    pub nginx_sites_available: String,
    /// Nginx sites-enabled directory.
    #[serde(default = "default_nginx_sites_enabled")]
    pub nginx_sites_enabled: String,
    /// Nginx per-domain include snippets directory.
    #[serde(default = "default_nginx_snippets_dir")]
    pub nginx_snippets_dir: String,
}

impl Default for PathsConfig {
    fn default() -> Self {
        Self {
            home_base: default_home_base(),
            nginx_conf_dir: default_nginx_conf_dir(),
            nginx_sites_available: default_nginx_sites_available(),
            nginx_sites_enabled: default_nginx_sites_enabled(),
            nginx_snippets_dir: default_nginx_snippets_dir(),
        }
    }
}

/// HTTP listener settings.
#[derive(Debug, Deserialize, Clone)]
pub struct ServerConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub cors_origins: Option<String>,
}

/// PostgreSQL connection settings.
#[derive(Deserialize, Clone)]
pub struct DatabaseConfig {
    pub url: String,
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseConfig")
            .field("url", &"[REDACTED]")
            .field("max_connections", &self.max_connections)
            .finish()
    }
}

/// JWT token settings.
#[derive(Deserialize, Clone)]
pub struct JwtConfig {
    pub secret: String,
    #[serde(default = "default_access_token_expiry")]
    pub access_token_expiry: u64,
    #[serde(default = "default_refresh_token_expiry")]
    pub refresh_token_expiry: u64,
}

impl fmt::Debug for JwtConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtConfig")
            .field("secret", &"[REDACTED]")
            .field("access_token_expiry", &self.access_token_expiry)
            .field("refresh_token_expiry", &self.refresh_token_expiry)
            .finish()
    }
}

// ── Default value functions ─────────────────────────────────────────────

fn default_host() -> String {
    "127.0.0.1".to_owned()
}

const fn default_port() -> u16 {
    3080
}

const fn default_max_connections() -> u32 {
    10
}

const fn default_access_token_expiry() -> u64 {
    900
}

const fn default_refresh_token_expiry() -> u64 {
    604_800
}

fn default_home_base() -> String {
    "/home".to_owned()
}

fn default_nginx_conf_dir() -> String {
    "/etc/nginx".to_owned()
}

fn default_nginx_sites_available() -> String {
    "/etc/nginx/sites-available".to_owned()
}

fn default_nginx_sites_enabled() -> String {
    "/etc/nginx/sites-enabled".to_owned()
}

fn default_nginx_snippets_dir() -> String {
    "/etc/nginx/amira.d".to_owned()
}

fn default_acme_directory() -> String {
    "https://acme-v02.api.letsencrypt.org/directory".to_owned()
}

fn default_cert_base_dir() -> String {
    "/opt/amira-solo/ssl/certs".to_owned()
}

fn default_acme_challenge_dir() -> String {
    "/opt/amira-solo/acme-challenges".to_owned()
}

const fn default_renewal_interval() -> u64 {
    6
}

const fn default_renewal_days() -> u64 {
    30
}

fn default_pdns_api_url() -> String {
    "http://127.0.0.1:8081".to_owned()
}

fn default_nameservers() -> Vec<String> {
    vec!["ns1.example.com".to_owned(), "ns2.example.com".to_owned()]
}

fn default_virtual_domains_map() -> String {
    "/etc/postfix/virtual_domains".to_owned()
}

fn default_virtual_mailbox_maps() -> String {
    "/etc/postfix/virtual_mailbox_maps".to_owned()
}

fn default_virtual_alias_maps() -> String {
    "/etc/postfix/virtual_alias_maps".to_owned()
}

fn default_dovecot_users_file() -> String {
    "/etc/dovecot/users".to_owned()
}

fn default_mail_base_dir() -> String {
    "/var/mail/vhosts".to_owned()
}

fn default_dkim_key_dir() -> String {
    "/etc/opendkim/keys".to_owned()
}

fn default_master_cf() -> String {
    "/etc/postfix/master.cf".to_owned()
}

fn default_sender_transport_maps() -> String {
    "/etc/postfix/sender_transport_maps".to_owned()
}

fn default_pg_user_host() -> String {
    "127.0.0.1".to_owned()
}

const fn default_pg_user_port() -> u16 {
    5433
}

fn default_pg_user_admin() -> String {
    "amira_pgadmin".to_owned()
}

fn default_mysql_host() -> String {
    "127.0.0.1".to_owned()
}

const fn default_mysql_port() -> u16 {
    3306
}

fn default_mysql_root_user() -> String {
    "root".to_owned()
}

fn default_ttyd_path() -> String {
    "/usr/local/bin/ttyd".to_owned()
}

fn default_code_server_path() -> String {
    "/usr/bin/code-server".to_owned()
}

const fn default_port_range_start() -> u16 {
    10000
}

const fn default_port_range_end() -> u16 {
    10999
}

const fn default_session_lifetime() -> u64 {
    28800
}

const fn default_max_sessions_per_account() -> i32 {
    2
}

const fn default_sandbox_enabled() -> bool {
    false
}

fn default_bwrap_path() -> String {
    "/usr/bin/bwrap".to_owned()
}

fn default_shared_extensions_dir() -> Option<String> {
    Some("/opt/amira-solo/code-server/extensions".to_owned())
}

const fn default_max_login_attempts() -> i32 {
    5
}

const fn default_lockout_minutes() -> i64 {
    30
}

fn default_clamscan_path() -> String {
    "/usr/bin/clamscan".to_owned()
}

fn default_quarantine_dir() -> String {
    "/opt/amira-solo/quarantine".to_owned()
}

fn default_lynis_path() -> String {
    "/usr/bin/lynis".to_owned()
}

fn default_rkhunter_path() -> String {
    "/usr/bin/rkhunter".to_owned()
}

fn default_chkrootkit_path() -> String {
    "/usr/bin/chkrootkit".to_owned()
}

fn default_server_ips() -> Vec<String> {
    vec![]
}

const fn default_true() -> bool {
    true
}

const fn default_process_monitor_interval() -> u64 {
    30
}

const fn default_security_scan_timeout() -> u64 {
    600
}

impl Config {
    /// Load configuration from a TOML file, then apply environment variable
    /// overrides for sensitive values.
    pub fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let contents = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read config file {}: {e}", path.display()))?;

        let mut config: Config = toml::from_str(&contents)
            .map_err(|e| format!("failed to parse config file {}: {e}", path.display()))?;

        // Environment variable overrides.
        if let Ok(url) = std::env::var("DATABASE_URL") {
            config.database.url = url;
        }
        if let Ok(secret) = std::env::var("JWT_SECRET") {
            config.jwt.secret = secret;
        }

        // Validate JWT secret minimum length for HS256 security.
        if config.jwt.secret.len() < 32 {
            return Err("JWT secret must be at least 32 characters for HS256 security".into());
        }

        if let Some(ref terminal) = config.terminal {
            if terminal.port_range_start < 1024
                || terminal.port_range_start > terminal.port_range_end
                || terminal.port_range_end > 64_535
                || terminal.port_range_end - terminal.port_range_start > 999
            {
                return Err(
                    "terminal port range must contain at most 1000 ports between 1024 and 64535"
                        .into(),
                );
            }
            if terminal.max_sessions_per_account < 1 || terminal.max_sessions_per_account > 32 {
                return Err("terminal.max_sessions_per_account must be between 1 and 32".into());
            }
            if terminal.session_lifetime_secs < 60 {
                return Err("terminal.session_lifetime_secs must be at least 60".into());
            }
            for (label, binary) in [
                ("terminal.ttyd_path", terminal.ttyd_path.as_str()),
                (
                    "terminal.code_server_path",
                    terminal.code_server_path.as_str(),
                ),
                ("terminal.bwrap_path", terminal.bwrap_path.as_str()),
            ] {
                if !Path::new(binary).is_absolute() || binary.chars().any(char::is_control) {
                    return Err(format!("{label} must be a safe absolute path").into());
                }
            }
            if terminal.proxy_ssl_cert.is_some() != terminal.proxy_ssl_key.is_some() {
                return Err(
                    "terminal.proxy_ssl_cert and proxy_ssl_key must be set together".into(),
                );
            }
            if terminal.code_server_cert.is_some() != terminal.code_server_cert_key.is_some() {
                return Err(
                    "terminal.code_server_cert and code_server_cert_key must be set together"
                        .into(),
                );
            }
        }

        // Validate clamscan_path is an absolute path in a known safe directory.
        let clamscan = &config.security.clamscan_path;
        if !clamscan.starts_with('/') {
            return Err("security.clamscan_path must be an absolute path".into());
        }
        let allowed_prefixes = ["/usr/bin/", "/usr/local/bin/", "/usr/sbin/"];
        if !allowed_prefixes.iter().any(|p| clamscan.starts_with(p)) {
            return Err(format!(
                "security.clamscan_path '{}' is not in an allowed directory (/usr/bin/, /usr/local/bin/, /usr/sbin/)",
                clamscan
            )
            .into());
        }

        // Validate backup encryption key if configured.
        if let Some(ref backups) = config.backups {
            if let Some(ref enc_key) = backups.encryption_key {
                let key_bytes = hex::decode(enc_key)
                    .map_err(|e| format!("backups.encryption_key is not valid hex: {e}"))?;
                if key_bytes.len() != 32 {
                    return Err(format!(
                        "backups.encryption_key must be 32 bytes (64 hex chars), got {} bytes",
                        key_bytes.len()
                    )
                    .into());
                }
            }
        }

        Ok(config)
    }
}

#[cfg(test)]
mod ssl_config_tests {
    use super::{LeafKeyType, SslConfig};

    #[test]
    fn leaf_key_type_defaults_to_p384_and_rejects_unknown_values() {
        let parse = |extra: &str| toml::from_str::<SslConfig>(extra);
        assert_eq!(parse("").unwrap().leaf_key_type, LeafKeyType::P384);
        assert_eq!(parse("leaf_key_type = \"p384\"").unwrap().leaf_key_type, LeafKeyType::P384);
        assert_eq!(parse("leaf_key_type = \"p256\"").unwrap().leaf_key_type, LeafKeyType::P256);
        for bad in ["\"rsa\"", "\"P384\"", "\"\"", "384"] {
            let error = parse(&format!("leaf_key_type = {bad}")).unwrap_err().to_string();
            assert!(error.contains("leaf_key_type"), "{bad}: {error}");
        }
        let error = parse("leaf_key_type = \"rsa\"").unwrap_err().to_string();
        assert!(error.contains("p384") && error.contains("p256"), "{error}");
    }
}

#[cfg(test)]
mod dns_config_tests {
    use super::DnsConfig;

    fn parse(ipv6_line: &str) -> DnsConfig {
        toml::from_str(&format!("powerdns_api_key = \"k\"\nserver_ipv4 = \"192.0.2.1\"\n{ipv6_line}")).unwrap()
    }

    #[test]
    fn blank_ipv6_means_no_ipv6() {
        assert_eq!(parse("server_ipv6 = \"\"").server_ipv6, None);
        assert_eq!(parse("server_ipv6 = \"  \"").server_ipv6, None);
        assert_eq!(parse("").server_ipv6, None);
        assert_eq!(parse("server_ipv6 = \"2001:db8::1\"").server_ipv6.as_deref(), Some("2001:db8::1"));
    }
}
