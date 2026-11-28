use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// An entry in the audit log.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct AuditLogEntry {
    pub id: i64,
    pub account_id: Option<Uuid>,
    pub action: String,
    pub resource_type: Option<String>,
    pub resource_id: Option<Uuid>,
    pub details: Option<serde_json::Value>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Query parameters for listing audit log entries.
#[derive(Debug, Deserialize)]
pub struct AuditLogQuery {
    /// Filter by action (e.g., "login", "create_account").
    pub action: Option<String>,
    /// Filter by resource type (e.g., "domain", "email_account").
    pub resource_type: Option<String>,
    /// Filter by account ID.
    pub account_id: Option<Uuid>,
    /// Page number (1-based, default: 1).
    #[serde(default = "default_page")]
    pub page: i64,
    /// Items per page (default: 50, max: 200).
    #[serde(default = "default_per_page")]
    pub per_page: i64,
}

fn default_page() -> i64 {
    1
}

fn default_per_page() -> i64 {
    50
}

/// Query parameters for purging audit log entries.
#[derive(Debug, Deserialize)]
pub struct AuditLogPurgeQuery {
    pub older_than_days: Option<i64>,
}

/// Paginated audit log response.
#[derive(Serialize)]
pub struct AuditLogResponse {
    pub entries: Vec<AuditLogEntry>,
    pub total: i64,
    pub page: i64,
    pub per_page: i64,
}

/// A UFW firewall rule parsed from `ufw status`.
#[derive(Debug, Clone, Serialize)]
pub struct FirewallRule {
    pub number: i32,
    pub to: String,
    pub action: String,
    pub from: String,
    pub comment: Option<String>,
    /// UFW repeats every rule for IPv6 with a "(v6)" suffix; kept so the list
    /// can badge it instead of showing the same rule twice unexplained.
    pub ipv6: bool,
}

/// UFW firewall status response.
#[derive(Serialize)]
pub struct FirewallStatus {
    pub active: bool,
    pub rules: Vec<FirewallRule>,
}

/// Request to add a firewall allow/deny rule.
#[derive(Deserialize)]
pub struct FirewallRuleRequest {
    /// "allow" or "deny"
    pub action: String,
    /// IP address or CIDR or "any"
    pub from: String,
    /// Port specification (e.g., "22/tcp", "80,443/tcp") or empty for all
    pub port: Option<String>,
    /// Comment for the rule
    pub comment: Option<String>,
}

/// Request to delete a firewall rule by number.
#[derive(Deserialize)]
pub struct FirewallDeleteRequest {
    pub rule_number: i32,
}

/// Request to enable/disable the firewall.
#[derive(Deserialize)]
pub struct FirewallToggleRequest {
    pub enabled: bool,
}

/// Fail2ban jail status.
#[derive(Debug, Clone, Serialize)]
pub struct Fail2banJail {
    pub name: String,
    /// What the jail protects against, in plain words (`None` for a jail
    /// the panel does not know).
    pub description: Option<&'static str>,
    pub currently_banned: i32,
    pub total_banned: i32,
    pub banned_ips: Vec<String>,
}

/// Full Fail2ban status.
#[derive(Serialize)]
pub struct Fail2banStatus {
    pub jails: Vec<Fail2banJail>,
}

/// Request to unban an IP from a Fail2ban jail.
#[derive(Deserialize)]
pub struct Fail2banUnbanRequest {
    pub jail: String,
    pub ip: String,
}

/// ClamAV scan result for a single file.
#[derive(Debug, Clone, Serialize)]
pub struct ClamScanResult {
    pub scanned_files: i32,
    pub infected_files: i32,
    pub output: String,
}

/// ClamAV installation and daemon status.
#[derive(Debug, Clone, Serialize)]
pub struct ClamavStatus {
    /// Whether clamscan binary is installed (on-demand scanning available).
    pub installed: bool,
    /// ClamAV version string (e.g. "ClamAV 1.0.0").
    pub version: Option<String>,
    /// Whether clamd daemon is running (real-time scanning + Rspamd integration).
    pub daemon_running: bool,
    /// Whether clamd daemon is enabled at boot.
    pub daemon_enabled: bool,
    /// RAM used by clamd daemon in MB (0 if not running).
    pub daemon_ram_mb: u64,
    /// Total server RAM in MB.
    pub total_ram_mb: u64,
    /// Available server RAM in MB.
    pub available_ram_mb: u64,
    /// Whether freshclam (signature updater) is running.
    pub freshclam_running: bool,
    /// Recommended minimum RAM for enabling the daemon.
    pub recommended_ram_mb: u64,
}

/// Request to trigger a ClamAV scan.
#[derive(Deserialize)]
pub struct ClamScanRequest {
    /// Directory to scan.
    pub path: String,
}

// ── Security Dashboard ─────────────────────────────────────────────

/// Aggregated security dashboard overview.
#[derive(Serialize)]
pub struct SecurityDashboard {
    pub virus_scans: VirusScanSummary,
    pub firewall: FirewallSummary,
    pub fail2ban: Fail2banSummary,
    pub lynis_score: Option<i32>,
    /// An RBL check has run at least once (else "Not checked yet", not "Clean").
    pub rbl_checked: bool,
    pub rbl_listed: bool,
    pub recent_events: Vec<SecurityEvent>,
    /// All unacknowledged events (`recent_events` holds the newest 10).
    pub unacknowledged_events: i64,
    pub quarantine_count: i64,
    pub pending_notifications: i64,
}

#[derive(Serialize)]
pub struct VirusScanSummary {
    pub total_scans: i64,
    pub total_infections: i64,
    /// Infected files found by scans of the last 30 days.
    pub recent_infections: i64,
    pub last_scan_at: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
pub struct FirewallSummary {
    pub active: bool,
    pub rules_count: i64,
    pub blocked_24h: i64,
    pub allowed_24h: i64,
    /// Why the live status could not be read (the card then says "Unknown"
    /// instead of a false "Inactive").
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct Fail2banSummary {
    pub active_jails: i32,
    pub currently_banned: i32,
    pub total_banned_24h: i32,
    /// Why fail2ban's status could not be read.
    pub error: Option<String>,
}

// ── Virus Scanner (enhanced) ───────────────────────────────────────

/// Database record for a virus scan.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct VirusScan {
    pub id: i64,
    pub account_id: Option<Uuid>,
    pub scan_type: String,
    pub scan_path: String,
    pub status: String,
    pub scanned_files: i32,
    pub infected_files: i32,
    pub quarantined_files: i32,
    pub output: Option<String>,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub duration_secs: Option<i32>,
}

/// Request for an enhanced ClamAV scan with quarantine option.
#[derive(Deserialize)]
pub struct EnhancedScanRequest {
    pub path: String,
    #[serde(default)]
    pub quarantine: bool,
    #[serde(default = "default_scan_type")]
    pub scan_type: String,
}

fn default_scan_type() -> String {
    "manual".to_owned()
}

/// Quarantined file record.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct QuarantinedFile {
    pub id: i64,
    pub scan_id: Option<i64>,
    pub account_id: Option<Uuid>,
    pub original_path: String,
    pub quarantine_path: String,
    pub threat_name: String,
    pub file_size: Option<i64>,
    pub file_hash: Option<String>,
    pub status: String,
    pub quarantined_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub resolved_by: Option<Uuid>,
}

/// Action to take on a quarantined file.
#[derive(Deserialize)]
pub struct QuarantineActionRequest {
    pub action: String, // "restore" or "delete"
}

/// Scan schedule definition.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct ScanSchedule {
    pub id: i64,
    pub account_id: Option<Uuid>,
    pub scan_path: String,
    pub frequency: String,
    pub is_active: bool,
    pub quarantine_on_detect: bool,
    pub last_run: Option<DateTime<Utc>>,
    pub next_run: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// Request to create/update a scan schedule.
#[derive(Deserialize)]
pub struct ScanScheduleRequest {
    pub scan_path: String,
    pub frequency: String,
    #[serde(default)]
    pub quarantine_on_detect: bool,
}

/// Query parameters for scan history.
#[derive(Deserialize)]
pub struct ScanHistoryQuery {
    #[serde(default = "default_page")]
    pub page: i64,
    #[serde(default = "default_per_page")]
    pub per_page: i64,
    pub status: Option<String>,
}

/// Paginated scan history response.
#[derive(Serialize)]
pub struct ScanHistoryResponse {
    pub scans: Vec<VirusScan>,
    pub total: i64,
    pub page: i64,
    pub per_page: i64,
}

// ── Firewall Logs ──────────────────────────────────────────────────

/// Parsed UFW firewall log entry.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct FirewallLogEntry {
    pub id: i64,
    pub action: String,
    pub direction: Option<String>,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub src_port: Option<i32>,
    pub dst_port: Option<i32>,
    pub protocol: Option<String>,
    pub interface: Option<String>,
    pub logged_at: DateTime<Utc>,
}

/// Paginated firewall log response.
#[derive(Serialize)]
pub struct FirewallLogResponse {
    pub logs: Vec<FirewallLogEntry>,
    pub total: i64,
    pub page: i64,
    pub per_page: i64,
}

#[derive(Serialize)]
pub struct IpCount {
    pub ip: String,
    pub count: i64,
}

// ── Lynis Audit ────────────────────────────────────────────────────

/// Lynis audit result.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct LynisAudit {
    pub id: i64,
    pub status: String,
    pub hardening_index: Option<i32>,
    pub warnings_count: i32,
    pub suggestions_count: i32,
    pub tests_performed: i32,
    pub warnings: serde_json::Value,
    pub suggestions: serde_json::Value,
    pub raw_log: Option<String>,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub duration_secs: Option<i32>,
    pub initiated_by: Option<Uuid>,
}

/// Paginated Lynis history response.
#[derive(Serialize)]
pub struct LynisHistoryResponse {
    pub audits: Vec<LynisAudit>,
    pub total: i64,
}

// ── Rootkit Scanner ────────────────────────────────────────────────

/// Rootkit scan result.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct RootkitScan {
    pub id: i64,
    pub scanner: String,
    pub status: String,
    pub warnings_count: i32,
    pub infected_count: i32,
    pub findings: serde_json::Value,
    pub raw_output: Option<String>,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub duration_secs: Option<i32>,
    pub initiated_by: Option<Uuid>,
}

/// Request to run a rootkit scan.
#[derive(Deserialize)]
pub struct RootkitScanRequest {
    pub scanner: String, // "rkhunter" or "chkrootkit"
}

// ── WAF (ModSecurity) ──────────────────────────────────────────────

/// WAF configuration (singleton row).
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct WafConfig {
    pub id: i32,
    pub enabled: bool,
    pub ruleset: String,
    pub paranoia_level: i32,
    pub disabled_rules: serde_json::Value,
    pub updated_at: DateTime<Utc>,
    /// Whether nginx can load ModSecurity on this server (not a column;
    /// filled in by `modsecurity::get_config`). Ubuntu 22.04 has no nginx
    /// connector package, so the WAF cannot be turned on there.
    #[sqlx(default)]
    pub module_available: bool,
}

/// Request to update WAF configuration.
#[derive(Deserialize)]
pub struct WafConfigUpdate {
    pub enabled: Option<bool>,
    pub paranoia_level: Option<i32>,
    pub disabled_rules: Option<Vec<String>>,
}

/// WAF event (blocked/logged request).
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct WafEvent {
    pub id: i64,
    pub rule_id: Option<String>,
    pub severity: Option<String>,
    pub client_ip: Option<String>,
    pub request_uri: Option<String>,
    pub matched_data: Option<String>,
    pub message: Option<String>,
    pub domain: Option<String>,
    pub action_taken: String,
    pub created_at: DateTime<Utc>,
    /// Request method (`GET`, `POST`, ...).
    pub http_method: Option<String>,
    /// Every attack rule that matched: `[{id, msg, severity, variable,
    /// data}]` (`variable`/`data` on events recorded since 1.12).
    pub rules: serde_json::Value,
    /// Plain explanation, attack heuristic and suggested exceptions
    /// (computed when listed, not stored).
    #[sqlx(skip)]
    #[serde(flatten)]
    pub insight: amira_waf::EventInsight,
}

/// Query parameters for WAF events.
#[derive(Deserialize)]
pub struct WafEventQuery {
    #[serde(default = "default_page")]
    pub page: i64,
    #[serde(default = "default_per_page")]
    pub per_page: i64,
    /// Only events of this website.
    #[serde(default)]
    pub domain: Option<String>,
}

/// A per-site WAF exception (`waf_exceptions`).
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct WafException {
    pub id: Uuid,
    /// `None`: every website on the server.
    pub domain_id: Option<Uuid>,
    /// The website's name (`None` for every site).
    pub domain: Option<String>,
    pub rule_id: String,
    pub target: Option<String>,
    pub path_prefix: Option<String>,
    pub note: String,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

/// Create a per-site WAF exception.
#[derive(Debug, Clone, Deserialize)]
// Unknown fields are refused: `domain` left out means every website, so a
// misspelt or guessed field (`domain_id`) must not silently widen the scope.
#[serde(deny_unknown_fields)]
pub struct WafExceptionRequest {
    /// The website (name). Leave out for every site.
    #[serde(default)]
    pub domain: Option<String>,
    pub rule_id: String,
    /// One field, e.g. `ARGS:password`; leave out to skip the whole rule.
    #[serde(default)]
    pub target: Option<String>,
    /// Pages whose address starts with this, e.g. `/api/law`.
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

/// Paginated WAF events response.
#[derive(Serialize)]
pub struct WafEventResponse {
    pub events: Vec<WafEvent>,
    pub total: i64,
    pub page: i64,
    pub per_page: i64,
}

// ── Bot Protection ─────────────────────────────────────────────────

/// Bot protection rule.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct BotProtectionRule {
    pub id: i64,
    pub name: String,
    pub rule_type: String,
    pub pattern: String,
    pub action: String,
    pub is_active: bool,
    pub priority: i32,
    pub rate_limit_rpm: Option<i32>,
    pub created_at: DateTime<Utc>,
    /// The one website the rule applies to; `None` = every website.
    pub domain_id: Option<Uuid>,
    /// That website's name (joined).
    pub domain: Option<String>,
    /// `manual`, `activity` (a one-click block), `ai_block`, `auto`
    /// (Auto-protect) or `trap` (a trap URL was requested).
    pub source: String,
    pub note: Option<String>,
    /// When the rule stops applying (Auto-protect blocks); `None` = never.
    pub expires_at: Option<DateTime<Utc>>,
}

/// Request to create/update a bot protection rule.
///
/// `rule_type`: `user_agent`, `ip_range` (alias `ip`), `path`, `referer`,
/// `asn` (`AS123`: every address range of that network); `action`: `block`
/// or `allow`. `domain_id` limits the rule to one website.
#[derive(Deserialize)]
pub struct BotProtectionRuleRequest {
    pub name: String,
    pub rule_type: String,
    pub pattern: String,
    #[serde(default = "default_bot_action")]
    pub action: String,
    #[serde(default = "default_priority")]
    pub priority: i32,
    /// Accepted from older clients and ignored: rules block or allow, nginx
    /// has no per-rule rate limit (stored as NULL).
    #[allow(dead_code)]
    #[serde(default)]
    pub rate_limit_rpm: Option<i32>,
    #[serde(default)]
    pub domain_id: Option<Uuid>,
}

fn default_bot_action() -> String {
    "block".to_owned()
}

const fn default_priority() -> i32 {
    100
}

// ── IP Blocklist ───────────────────────────────────────────────────

/// IP blocklist source.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct IpBlocklist {
    pub id: i64,
    pub name: String,
    pub source_url: String,
    pub is_active: bool,
    pub entries_count: i32,
    pub last_updated: Option<DateTime<Utc>>,
    pub update_frequency_hours: i32,
    pub created_at: DateTime<Utc>,
}

/// Request to create/update an IP blocklist source.
#[derive(Deserialize)]
pub struct IpBlocklistRequest {
    pub name: String,
    pub source_url: String,
    #[serde(default = "default_update_hours")]
    pub update_frequency_hours: i32,
    /// Kept as is when omitted (new lists start active).
    #[serde(default)]
    pub is_active: Option<bool>,
}

/// Body of the on/off endpoints (`{"active": true}`).
#[derive(Debug, Deserialize)]
pub struct ActiveToggleRequest {
    pub active: bool,
}

const fn default_update_hours() -> i32 {
    24
}

/// IP blocklist entry.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct IpBlocklistEntry {
    pub id: i64,
    pub blocklist_id: i64,
    pub ip_cidr: String,
    pub category: Option<String>,
}

/// IP check request.
#[derive(Deserialize)]
pub struct IpCheckRequest {
    pub ip: String,
}

/// IP check result.
#[derive(Serialize)]
pub struct IpCheckResult {
    pub ip: String,
    pub is_blocked: bool,
    pub matching_lists: Vec<String>,
}

// ── RBL Monitor ────────────────────────────────────────────────────

/// RBL check result.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct RblCheck {
    pub id: i64,
    pub ip_address: String,
    pub total_lists: i32,
    pub listed_count: i32,
    pub listings: serde_json::Value,
    pub checked_at: DateTime<Utc>,
}

/// Individual RBL list result (for JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RblListResult {
    pub provider: String,
    pub listed: bool,
    pub detail: Option<String>,
}

// ── Process Monitor ────────────────────────────────────────────────

/// Detected suspicious process.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct SuspiciousProcess {
    pub id: i64,
    pub pid: i32,
    pub user_name: Option<String>,
    pub account_id: Option<Uuid>,
    pub command: String,
    pub cpu_pct: Option<f32>,
    pub mem_pct: Option<f32>,
    pub reason: String,
    pub action_taken: Option<String>,
    pub detected_at: DateTime<Utc>,
}

/// Request to kill a suspicious process.
#[derive(Deserialize)]
pub struct KillProcessRequest {
    pub pid: i32,
}

// ── Notifications ──────────────────────────────────────────────────

/// Notification channel configuration.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct NotificationChannel {
    pub id: i64,
    pub name: String,
    pub channel_type: String,
    pub config: serde_json::Value,
    pub is_active: bool,
    pub event_filters: serde_json::Value,
    pub min_severity: String,
    /// Whether this channel receives the AI Security Guard's critical alerts
    /// and one-tap approvals (spec §9; default on for every active channel).
    #[sqlx(default)]
    pub critical_alerts: bool,
    pub created_at: DateTime<Utc>,
    /// Outcome of the most recent delivery to this channel (`sent`,
    /// `failed`, `pending`), when the listing query includes it.
    #[sqlx(default)]
    pub last_status: Option<String>,
    #[sqlx(default)]
    pub last_error: Option<String>,
    #[sqlx(default)]
    pub last_attempt_at: Option<DateTime<Utc>>,
}

/// Request to create/update a notification channel.
#[derive(Deserialize)]
pub struct NotificationChannelRequest {
    pub name: String,
    pub channel_type: String,
    pub config: serde_json::Value,
    pub event_filters: Option<Vec<String>>,
    /// The dialog's Active switch (create: on when omitted; update: kept).
    #[serde(default)]
    pub is_active: Option<bool>,
    #[serde(default = "default_min_severity")]
    pub min_severity: String,
    /// Whether this channel gets the guard's critical alerts + approvals;
    /// omitted keeps the current value (a new channel starts on).
    #[serde(default)]
    pub critical_alerts: Option<bool>,
}

fn default_min_severity() -> String {
    "medium".to_owned()
}

/// Notification queue entry.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct NotificationQueueEntry {
    pub id: i64,
    pub channel_id: i64,
    pub event_id: Option<i64>,
    pub subject: String,
    pub body: String,
    pub status: String,
    pub attempts: i32,
    pub error_message: Option<String>,
    pub created_at: DateTime<Utc>,
    pub sent_at: Option<DateTime<Utc>>,
}

// ── DB Scanner ─────────────────────────────────────────────────────

/// Database security scan result.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct DbScanResult {
    pub id: i64,
    pub db_type: String,
    pub status: String,
    pub total_checks: i32,
    pub warnings_count: i32,
    pub critical_count: i32,
    pub findings: serde_json::Value,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

/// Individual finding in a DB scan (for JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbScanFinding {
    pub check: String,
    pub severity: String,
    pub message: String,
    pub recommendation: Option<String>,
}

/// Request to run a DB scan.
#[derive(Deserialize)]
pub struct DbScanRequest {
    pub db_type: String, // "mysql" or "postgresql"
}

// ── Security Events ────────────────────────────────────────────────

/// Unified security event.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct SecurityEvent {
    pub id: i64,
    pub event_type: String,
    pub severity: String,
    pub source: String,
    pub account_id: Option<Uuid>,
    pub ip_address: Option<String>,
    pub details: Option<serde_json::Value>,
    pub acknowledged: bool,
    pub created_at: DateTime<Utc>,
}

/// Query parameters for security events.
#[derive(Deserialize)]
pub struct SecurityEventQuery {
    #[serde(default = "default_page")]
    pub page: i64,
    #[serde(default = "default_per_page")]
    pub per_page: i64,
    pub severity: Option<String>,
    pub event_type: Option<String>,
    pub acknowledged: Option<bool>,
}

/// Paginated security events response.
#[derive(Serialize)]
pub struct SecurityEventResponse {
    pub events: Vec<SecurityEvent>,
    pub total: i64,
    pub page: i64,
    pub per_page: i64,
}

/// Request to acknowledge security events.
#[derive(Deserialize)]
pub struct AcknowledgeEventsRequest {
    pub event_ids: Vec<i64>,
}

// ── Firewall log filters (Firewall Logs page) ─────────────────────

/// Query parameters of `GET /firewall/logs`: `action` (BLOCK, ALLOW, LIMIT,
/// AUDIT or all), `src_ip` (an address, or a prefix ending in `.`/`:` such as
/// `203.0.113.`) and `dst_port`. They combine.
#[derive(Deserialize)]
pub struct FirewallLogFilterQuery {
    #[serde(default = "default_page")]
    pub page: i64,
    #[serde(default = "default_per_page")]
    pub per_page: i64,
    pub action: Option<String>,
    pub src_ip: Option<String>,
    pub dst_port: Option<i32>,
}

/// Validated firewall log filters, ready to bind (`None` = no filter).
#[derive(Debug, PartialEq, Eq)]
pub struct FirewallLogFilter {
    pub action: Option<String>,
    /// `LIKE` pattern: the address itself, or `prefix%`.
    pub src_pattern: Option<String>,
    pub dst_port: Option<i32>,
}

impl FirewallLogFilter {
    /// Validate the raw query values (422 on a bad one).
    pub fn from_query(
        action: Option<&str>,
        src_ip: Option<&str>,
        dst_port: Option<i32>,
    ) -> Result<Self, crate::error::AppError> {
        use crate::error::AppError;
        let action = action
            .map(str::trim)
            .filter(|a| !a.is_empty() && !a.eq_ignore_ascii_case("all"))
            .map(str::to_ascii_uppercase);
        if let Some(a) = action.as_deref() {
            if !matches!(a, "BLOCK" | "ALLOW" | "LIMIT" | "AUDIT") {
                return Err(AppError::Validation(format!(
                    "invalid action '{a}'; expected BLOCK, ALLOW, LIMIT or AUDIT"
                )));
            }
        }
        let src_ip = src_ip.map(str::trim).filter(|ip| !ip.is_empty());
        if let Some(ip) = src_ip {
            if ip.len() > 45 || !ip.chars().all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':') {
                return Err(AppError::Validation(format!(
                    "'{ip}' is not an IP address or address prefix"
                )));
            }
        }
        // An address matches exactly; a prefix ("203.0.113.") matches its range.
        let src_pattern = src_ip.map(|ip| {
            if ip.ends_with('.') || ip.ends_with(':') {
                format!("{ip}%")
            } else {
                ip.to_owned()
            }
        });
        if let Some(p) = dst_port {
            if !(1..=65_535).contains(&p) {
                return Err(AppError::Validation(format!(
                    "dst_port must be 1 to 65535, got {p}"
                )));
            }
        }
        Ok(Self { action, src_pattern, dst_port })
    }
}

/// `GET /firewall/logs/stats`: last 24 hours (rate-limited connections
/// count as blocked) and whether the UFW log can be read.
#[derive(Serialize)]
pub struct FirewallLogStatsDetail {
    pub blocked_24h: i64,
    pub allowed_24h: i64,
    pub top_blocked_ips: Vec<IpCount>,
    /// `ok`, `missing` (UFW logging off) or `unreadable` (panel user not in
    /// the `adm` group).
    pub log_source: &'static str,
    /// When the log parser last advanced its offset.
    pub last_parsed_at: Option<DateTime<Utc>>,
}

#[cfg(test)]
mod firewall_log_filter_tests {
    use super::FirewallLogFilter;

    #[test]
    fn empty_and_all_mean_no_filter() {
        let f = FirewallLogFilter::from_query(Some("all"), Some("  "), None).unwrap();
        assert_eq!(f, FirewallLogFilter { action: None, src_pattern: None, dst_port: None });
        let f = FirewallLogFilter::from_query(None, None, None).unwrap();
        assert_eq!(f.action, None);
    }

    #[test]
    fn actions_are_normalised_and_checked() {
        for (raw, want) in [("block", "BLOCK"), ("LIMIT", "LIMIT"), ("Audit", "AUDIT"), (" allow ", "ALLOW")] {
            let f = FirewallLogFilter::from_query(Some(raw), None, None).unwrap();
            assert_eq!(f.action.as_deref(), Some(want));
        }
        assert!(FirewallLogFilter::from_query(Some("DROP"), None, None).is_err());
        assert!(FirewallLogFilter::from_query(Some("BLOCK' OR 1=1"), None, None).is_err());
    }

    #[test]
    fn addresses_and_prefixes() {
        let f = FirewallLogFilter::from_query(None, Some("203.0.113.7"), None).unwrap();
        assert_eq!(f.src_pattern.as_deref(), Some("203.0.113.7"));
        let f = FirewallLogFilter::from_query(None, Some("203.0.113."), None).unwrap();
        assert_eq!(f.src_pattern.as_deref(), Some("203.0.113.%"));
        let f = FirewallLogFilter::from_query(None, Some("2001:db8:"), None).unwrap();
        assert_eq!(f.src_pattern.as_deref(), Some("2001:db8:%"));
        assert!(FirewallLogFilter::from_query(None, Some("1.2.3.4%"), None).is_err());
        assert!(FirewallLogFilter::from_query(None, Some("evil.com"), None).is_err());
    }

    #[test]
    fn ports_must_be_real() {
        assert_eq!(FirewallLogFilter::from_query(None, None, Some(22)).unwrap().dst_port, Some(22));
        assert!(FirewallLogFilter::from_query(None, None, Some(0)).is_err());
        assert!(FirewallLogFilter::from_query(None, None, Some(70_000)).is_err());
    }
}
