export interface Plan {
	id: string;
	name: string;
	disk_mb: number;
	bandwidth_mb: number;
	max_domains: number;
	max_email_accounts: number;
	max_databases: number;
	max_mysql_connections: number;
	cpu_limit_pct: number;
	memory_limit_mb: number;
	max_ftp_accounts: number;
	allow_codeserver: boolean;
	allow_terminal: boolean;
	allow_nodejs: boolean;
	allow_python: boolean;
	is_active: boolean;
	created_at: string;
	updated_at: string;
	plan_type: string;
	max_accounts: number | null;
	max_total_disk_mb: number | null;
	max_total_bandwidth_mb: number | null;
	can_create_plans: boolean;
	max_custom_plans: number | null;
	owner_id: string | null;
	allow_docker: boolean;
	max_docker_containers: number;
	docker_memory_limit_mb: number;
	docker_cpu_limit_pct: number;
	allow_email_marketing: boolean;
	max_marketing_lists: number;
	max_marketing_subscribers: number;
	max_campaigns_per_month: number;
	allow_binary_apps: boolean;
}

export interface CreatePlanRequest {
	name: string;
	disk_mb?: number;
	bandwidth_mb?: number;
	max_domains?: number;
	max_email_accounts?: number;
	max_databases?: number;
	max_mysql_connections?: number;
	cpu_limit_pct?: number;
	memory_limit_mb?: number;
	max_ftp_accounts?: number;
	allow_codeserver?: boolean;
	allow_terminal?: boolean;
	allow_nodejs?: boolean;
	allow_python?: boolean;
	is_active?: boolean;
	plan_type?: string;
	max_accounts?: number;
	max_total_disk_mb?: number;
	max_total_bandwidth_mb?: number;
	can_create_plans?: boolean;
	max_custom_plans?: number;
	allow_docker?: boolean;
	max_docker_containers?: number;
	docker_memory_limit_mb?: number;
	docker_cpu_limit_pct?: number;
	allow_email_marketing?: boolean;
	max_marketing_lists?: number;
	max_marketing_subscribers?: number;
	max_campaigns_per_month?: number;
}

export interface UpdatePlanRequest {
	name?: string;
	disk_mb?: number;
	bandwidth_mb?: number;
	max_domains?: number;
	max_email_accounts?: number;
	max_databases?: number;
	max_mysql_connections?: number;
	cpu_limit_pct?: number;
	memory_limit_mb?: number;
	max_ftp_accounts?: number;
	allow_codeserver?: boolean;
	allow_terminal?: boolean;
	allow_nodejs?: boolean;
	allow_python?: boolean;
	is_active?: boolean;
	plan_type?: string;
	max_accounts?: number;
	max_total_disk_mb?: number;
	max_total_bandwidth_mb?: number;
	can_create_plans?: boolean;
	max_custom_plans?: number;
	allow_docker?: boolean;
	max_docker_containers?: number;
	docker_memory_limit_mb?: number;
	docker_cpu_limit_pct?: number;
	allow_email_marketing?: boolean;
	max_marketing_lists?: number;
	max_marketing_subscribers?: number;
	max_campaigns_per_month?: number;
}

export interface Account {
	id: string;
	email: string;
	role: string;
	username: string;
	plan_id: string | null;
	parent_id: string | null;
	status: string;
	totp_enabled: boolean;
	system_username: string | null;
	home_directory: string | null;
	disk_usage_mb: number;
	bandwidth_usage_mb: number;
	created_at: string;
	updated_at: string;
}

export interface AccountSummary {
	id: string;
	email: string;
	username: string;
	role: string;
	plan_id: string | null;
	parent_id: string | null;
	plan_name: string | null;
	status: string;
	system_username: string | null;
	disk_usage_mb: number;
	bandwidth_usage_mb: number;
	domain_count: number | null;
	created_at: string;
}

export interface PaginatedResponse<T> {
	data: T[];
	total: number;
	page: number;
	per_page: number;
	total_pages: number;
}

export interface CreateAccountRequest {
	email: string;
	username: string;
	password: string;
	plan_id: string;
	parent_id?: string;
	role?: string;
}

export interface UpdateAccountRequest {
	email?: string;
	password?: string;
	plan_id?: string;
}

export interface Domain {
	id: string;
	account_id: string;
	domain: string;
	domain_type: string;
	parent_domain_id: string | null;
	document_root: string | null;
	php_version: string | null;
	ssl_enabled: boolean | null;
	ssl_cert_path: string | null;
	ssl_key_path: string | null;
	ssl_expiry: string | null;
	ssl_auto_renew: boolean | null;
	ssl_issuer: string | null;
	status: string | null;
	created_at: string;
	updated_at: string;
	/** Plain HTTP redirects to HTTPS while the site has a valid certificate (null: on). */
	force_https?: boolean | null;
	/** The HTTPS redirect can be turned off on this server (MiraServe 0.1.3+). */
	plain_http_supported?: boolean;
	/** Taken out of Nginx because its own configuration made `nginx -t` fail. */
	site_offline?: boolean;
	/** The Nginx error for this site (single-domain reads). */
	offline_reason?: string | null;
}

export interface CreateDomainRequest {
	domain: string;
	domain_type?: string;
	parent_domain_id?: string;
	php_version?: string;
	document_root?: string;
}

export interface UpdateDomainRequest {
	php_version?: string;
	document_root?: string;
	ssl_enabled?: boolean;
	/** Off only on MiraServe 0.1.3 or later (`WebServerInfo.plain_http`). */
	force_https?: boolean;
}

export interface FileEntry {
	name: string;
	path: string;
	is_dir: boolean;
	size: number;
	permissions: string;
	modified: string | null;
}

// ── SSL types ─────────────────────────────────────────────────────────
export interface SslStatus {
	ssl_enabled: boolean;
	issuer: string | null;
	subject: string | null;
	valid_from: string | null;
	valid_until: string | null;
	auto_renew: boolean;
	days_until_expiry: number | null;
}

export interface SslDashboardEntry {
	domain_id: string;
	domain: string;
	issuer: string | null;
	valid_until: string | null;
	auto_renew: boolean | null;
	days_until_expiry: number | null;
}

export interface UploadCertRequest {
	certificate: string;
	private_key: string;
	ca_bundle?: string;
}

// ── DNS types ─────────────────────────────────────────────────────────
export interface DnsRecord {
	id: string;
	domain_id: string | null;
	record_type: string;
	name: string;
	content: string;
	ttl: number | null;
	priority: number | null;
	cf_record_id?: string | null;
	cf_proxied: boolean;
	server_zone?: string | null;
	created_at: string | null;
	updated_at: string | null;
}

export interface CreateDnsRecordRequest {
	record_type: string;
	name: string;
	content: string;
	ttl?: number;
	priority?: number;
	cf_proxied?: boolean;
}

export interface UpdateDnsRecordRequest {
	content?: string;
	ttl?: number;
	priority?: number;
	cf_proxied?: boolean;
}

// ── Cloudflare types ─────────────────────────────────────────────────
export interface DomainCfConfig {
	id: string;
	domain_id: string;
	cf_zone_id: string;
	cf_zone_name: string;
	cf_token_set: boolean;
	token_source: string;
	enabled: boolean;
	proxy_default: boolean;
	last_sync_at: string | null;
	last_sync_error: string | null;
	sync_status: 'idle' | 'syncing' | 'success' | 'error';
	created_at: string;
	updated_at: string;
}

export interface SetupCloudflareRequest {
	cf_api_token: string;
}

export interface UpdateCloudflareRequest {
	enabled?: boolean;
	proxy_default?: boolean;
}

export interface GlobalCfConfig {
	id: string;
	cf_token_set: boolean;
	cf_account_id: string | null;
	enabled: boolean;
	proxy_default: boolean;
	auto_setup_on_create: boolean;
	last_verified_at: string | null;
	verification_status: 'unverified' | 'valid' | 'invalid';
	created_at: string;
	updated_at: string;
}

export interface SetGlobalCfTokenRequest {
	cf_api_token: string;
	proxy_default?: boolean;
	auto_setup_on_create?: boolean;
}

export interface UpdateGlobalCfRequest {
	enabled?: boolean;
	proxy_default?: boolean;
	auto_setup_on_create?: boolean;
}

export interface DdnsConfig {
	id: string;
	enabled: boolean;
	check_interval: number;
	last_known_ipv4: string | null;
	last_check_at: string | null;
	last_change_at: string | null;
	provider: 'ipify' | 'ifconfig' | 'icanhazip';
	created_at: string;
	updated_at: string;
}

export interface UpdateDdnsRequest {
	enabled?: boolean;
	check_interval?: number;
	provider?: string;
}

// ── Email types ───────────────────────────────────────────────────────
export interface EmailAccount {
	id: string;
	account_id: string;
	domain_id: string;
	email: string;
	quota_mb: number | null;
	used_mb: number | null;
	is_active: boolean | null;
	catchall: boolean | null;
	autoresponder_enabled: boolean | null;
	autoresponder_subject: string | null;
	autoresponder_body: string | null;
	created_at: string | null;
	updated_at: string | null;
}

export interface EmailForwarder {
	id: string;
	account_id: string;
	domain_id: string;
	source_email: string;
	destination_email: string;
	created_at: string | null;
}

export interface DkimStatus {
	has_dkim: boolean;
	selector?: string;
	public_key?: string;
	dns_record?: string;
	created_at?: string;
}

export interface CreateEmailAccountRequest {
	email: string;
	password: string;
	quota_mb?: number;
}

export interface UpdateEmailAccountRequest {
	password?: string;
	quota_mb?: number;
	is_active?: boolean;
	catchall?: boolean;
	autoresponder_enabled?: boolean;
	autoresponder_subject?: string;
	autoresponder_body?: string;
}

export interface CreateForwarderRequest {
	source_email: string;
	destination_email: string;
}

// ── Database types ────────────────────────────────────────────────────
export interface ManagedDatabase {
	id: string;
	account_id: string;
	name: string;
	db_type: string;
	db_user: string;
	size_mb: number | null;
	remote_access: boolean | null;
	created_at: string | null;
	updated_at: string | null;
	/** PostgreSQL only: PostGIS (maps) is switched on. */
	postgis?: boolean;
}

export interface CreateDatabaseRequest {
	name: string;
	password: string;
	db_type?: string;
	/** PostgreSQL only: switch PostGIS on in the new database. */
	postgis?: boolean;
}

export interface UpdateDatabaseRequest {
	password?: string;
	remote_access?: boolean;
}

// ── Database Users & Grants ─────────────────────────────────────────

export interface DatabaseUser {
	id: string;
	account_id: string;
	username: string;
	max_connections: number | null;
	db_type: string;
	created_at: string | null;
	updated_at: string | null;
}

export interface DatabaseUserGrant {
	id: string;
	database_id: string;
	db_user_id: string;
	host: string;
	privileges: string;
	granted_at: string | null;
}

export interface UserGrant {
	grant_id: string;
	db_user_id: string;
	username: string;
	privileges: string;
	host: string;
}

export interface CreateDbUserRequest {
	username_suffix: string;
	password: string;
	db_type?: string;
}

export interface UpdateDbUserRequest {
	password: string;
}

export interface GrantUserRequest {
	db_user_id: string;
	privileges: string[];
}

export interface DatabaseWizardRequest {
	db_name: string;
	username: string;
	password: string;
	privileges: string[];
	db_type?: string;
	/** PostgreSQL only: switch PostGIS on in the new database. */
	postgis?: boolean;
}

// ── WordPress types ─────────────────────────────────────────────────
export interface WordPressInstall {
	id: string;
	account_id: string;
	domain_id: string;
	path: string | null;
	version: string | null;
	admin_user: string | null;
	admin_email: string | null;
	table_prefix: string | null;
	auto_update: boolean | null;
	nginx_cache_enabled: boolean | null;
	status: string | null;
	db_name: string | null;
	db_user: string | null;
	installed_at: string;
	updated_at: string;
}

export interface InstallWordPressRequest {
	title: string;
	admin_user: string;
	admin_password: string;
	admin_email: string;
	path?: string;
	table_prefix?: string;
}

// ── WP Toolkit types (ported from Amira Pro) ────────────────────────
export type WpJobKind = 'clone' | 'copy_data' | 'backup' | 'restore' | 'update';
export type WpJobStatus = 'running' | 'done' | 'failed';

/** Long-running toolkit job on one install (current or last). */
export interface WpJob {
	kind: WpJobKind;
	status: WpJobStatus;
	/** Progress line while running, error text when failed, summary when done. */
	message: string | null;
	started_at: string;
	finished_at: string | null;
}

export interface WpInstallDetail extends WordPressInstall {
	/** Set on clones: the install this one was copied from. */
	source_install_id: string | null;
	/** Cloned with "hide from search engines". */
	is_staging: boolean;
	job_kind: WpJobKind | null;
	job_status: WpJobStatus | null;
	job_message: string | null;
	job_started_at: string | null;
	job_finished_at: string | null;
}

export interface WpOverview {
	install: WpInstallDetail;
	domain: string;
	/** Site URL including path, e.g. "https://example.com/blog". */
	url: string;
	site_title: string | null;
	version: string | null;
	/** Newer core version available, or null. */
	core_update: string | null;
	plugins_total: number;
	plugins_updates: number;
	themes_total: number;
	themes_updates: number;
	active_theme: string | null;
	/** blog_public = 0 */
	search_engines_blocked: boolean;
	job: WpJob | null;
	/** Solo Full: clone, copy data, backups, break-in and vulnerability checks. */
	full: boolean;
}

/** One site of the "All sites" list (with its last security check). */
export interface WpListSite {
	id: string;
	account_id: string;
	domain_id: string;
	domain: string;
	path: string | null;
	version: string | null;
	admin_user: string | null;
	status: string | null;
	is_staging: boolean;
	source_install_id: string | null;
	job_kind: WpJobKind | null;
	job_status: WpJobStatus | null;
	installed_at: string;
	/** null = never checked. */
	scanned_at: string | null;
	danger: number | null;
	warning: number | null;
	plugin_updates: number | null;
	theme_updates: number | null;
	scan_error: string | null;
}

export interface WpList {
	sites: WpListSite[];
	/** Solo Full extras are available (WordPress Security overview etc.). */
	full: boolean;
}

/** A plugin or a theme. */
export interface WpPlugin {
	name: string;
	title: string;
	status: 'active' | 'inactive' | 'must-use' | 'dropin' | 'parent' | 'active-network';
	version: string;
	update: 'available' | 'none';
	update_version: string | null;
}

export type WpPluginAction = 'activate' | 'deactivate' | 'update' | 'delete';
export type WpThemeAction = 'activate' | 'update' | 'delete';

export interface WpActionResult {
	name: string;
	ok: boolean;
	error: string | null;
}

export type WpCheckStatus = 'ok' | 'warning' | 'danger';

export interface WpSecurityCheck {
	id: string;
	title: string;
	description: string;
	status: WpCheckStatus;
	detail: string | null;
	fixable: boolean;
}

export interface WpBackup {
	id: string;
	created_at: string;
	size_bytes: number;
	note: string | null;
}

export interface WpCloneRequest {
	target_domain_id: string;
	target_path?: string;
	noindex?: boolean;
}

export interface WpCopyDataRequest {
	target_install_id: string;
	files: boolean;
	database: boolean;
	backup_first?: boolean;
}

// ── WordPress Security (every site, Solo Full) ─────────────────────
export interface WpFleetSite {
	install_id: string;
	domain: string;
	path: string | null;
	is_staging: boolean;
	version: string | null;
	/** null = never scanned. */
	scanned_at: string | null;
	checks: WpSecurityCheck[] | null;
	danger: number | null;
	warning: number | null;
	plugin_updates: number | null;
	theme_updates: number | null;
	/** Why the last scan of this site failed. */
	error: string | null;
}

/** What a bulk fix run did on one site. */
export interface WpFleetOutcome {
	install_id: string;
	domain: string;
	fixed: string[];
	failed: string[];
	note: string | null;
}

/** The current or last server-wide scan/fix run. */
export interface WpFleetRun {
	running: boolean;
	kind: 'scan' | 'fix' | null;
	total: number;
	done: number;
	started_at: string | null;
	finished_at: string | null;
	/** Email of who started it, or "daily scan". */
	started_by: string | null;
	/** Fix runs only. */
	results: WpFleetOutcome[];
}

export interface WpFleet {
	sites: WpFleetSite[];
	run: WpFleetRun;
	/** Check ids that can be fixed in bulk. */
	bulk_fixes: string[];
}

export interface WpFleetFixRequest {
	install_ids: string[];
	fixes: string[];
	update_plugins?: boolean;
}

// ── Laravel types ─────────────────────────────────────────────────────
export interface LaravelInstall {
	id: string;
	account_id: string;
	domain_id: string;
	path: string | null;
	version: string | null;
	status: string | null;
	db_name: string | null;
	db_user: string | null;
	installed_at: string;
	updated_at: string;
}

export interface InstallLaravelRequest {
	path?: string;
}

export interface ArtisanCommandRequest {
	command: string;
}

export interface ArtisanCommandResponse {
	output: string;
}

// ── App types ────────────────────────────────────────────────────────
export interface App {
	id: string;
	account_id: string;
	domain_id: string;
	name: string;
	app_type: string;
	runtime_version: string | null;
	entry_point: string | null;
	port: number | null;
	env_vars: Record<string, string> | null;
	status: string | null;
	startup_mode: string | null;
	git_repo_url: string | null;
	git_branch: string | null;
	deploy_on_push: boolean | null;
	build_command: string | null;
	deploy_command: string | null;
	args: string | null;
	health_check_path: string | null;
	created_at: string | null;
	updated_at: string | null;
}

export interface CreateAppRequest {
	name: string;
	app_type: string;
	runtime_version?: string;
	entry_point?: string;
	env_vars?: Record<string, string>;
	startup_mode?: string;
	args?: string;
}

export interface UpdateAppRequest {
	entry_point?: string;
	env_vars?: Record<string, string>;
	startup_mode?: string;
	runtime_version?: string;
	git_repo_url?: string;
	git_branch?: string;
	deploy_on_push?: boolean;
	build_command?: string;
	deploy_command?: string;
	args?: string;
	health_check_path?: string;
}

// ── Terminal types ───────────────────────────────────────────────────
export interface TerminalSession {
	id: string;
	account_id: string;
	session_token: string;
	session_type: string;
	port: number;
	pid: number | null;
	status: string | null;
	created_at: string | null;
	expires_at: string;
	server_ip?: string;
	code_server_domain?: string;
	proxy_host?: string;
	proxy_port?: number;
	/** MiraServe variant: the session's path under the panel's own address (`/code/<port>/<token>`). */
	proxy_path?: string;
	proxy_ssl?: boolean;
}

// ── Security types ──────────────────────────────────────────────────
export interface FirewallRule {
	number: number;
	to: string;
	action: string;
	from: string;
	comment: string | null;
	/** UFW's "(v6)" copy of a rule. */
	ipv6?: boolean;
}

export interface FirewallStatus {
	active: boolean;
	rules: FirewallRule[];
}

export interface FirewallRuleRequest {
	action: string;
	from: string;
	port?: string;
	comment?: string;
}

export interface Fail2banJail {
	name: string;
	/** What the jail protects against (null for a jail the panel does not know). */
	description?: string | null;
	currently_banned: number;
	total_banned: number;
	banned_ips: string[];
}

export interface Fail2banStatus {
	jails: Fail2banJail[];
}

export interface ClamScanResult {
	scanned_files: number;
	infected_files: number;
	output: string;
}

export interface AuditLogEntry {
	id: number;
	account_id: string | null;
	action: string;
	resource_type: string | null;
	resource_id: string | null;
	details: Record<string, unknown> | null;
	ip_address: string | null;
	user_agent: string | null;
	created_at: string;
}

export interface AuditLogResponse {
	entries: AuditLogEntry[];
	total: number;
	page: number;
	per_page: number;
}

// ── Enhanced Security types ────────────────────────────────────────

export interface SecurityDashboard {
	virus_scans: VirusScanSummary;
	firewall: FirewallSummary;
	fail2ban: Fail2banSummary;
	lynis_score: number | null;
	rbl_checked?: boolean;
	rbl_listed: boolean;
	recent_events: SecurityEvent[];
	/** All unacknowledged events (recent_events holds the newest 10). */
	unacknowledged_events?: number;
	quarantine_count: number;
	pending_notifications: number;
}

export interface VirusScanSummary {
	total_scans: number;
	total_infections: number;
	/** Infected files found by scans of the last 30 days. */
	recent_infections?: number;
	last_scan_at: string | null;
}

export interface FirewallSummary {
	active: boolean;
	rules_count: number;
	blocked_24h: number;
	allowed_24h: number;
	/** The live status could not be read. */
	error?: string | null;
}

export interface Fail2banSummary {
	active_jails: number;
	currently_banned: number;
	total_banned_24h: number;
	/** fail2ban's status could not be read. */
	error?: string | null;
}

export interface VirusScan {
	id: number;
	account_id: string | null;
	scan_type: string;
	scan_path: string;
	status: string;
	scanned_files: number;
	infected_files: number;
	quarantined_files: number;
	output: string | null;
	started_at: string;
	completed_at: string | null;
	duration_secs: number | null;
}

export interface QuarantinedFile {
	id: number;
	scan_id: number | null;
	account_id: string | null;
	original_path: string;
	quarantine_path: string;
	threat_name: string;
	file_size: number | null;
	file_hash: string | null;
	status: string;
	quarantined_at: string;
	resolved_at: string | null;
	resolved_by: string | null;
}

export interface ScanSchedule {
	id: number;
	account_id: string | null;
	scan_path: string;
	frequency: string;
	is_active: boolean;
	quarantine_on_detect: boolean;
	last_run: string | null;
	next_run: string;
	created_at: string;
}

export interface ScanHistoryResponse {
	scans: VirusScan[];
	total: number;
	page: number;
	per_page: number;
}

export interface ClamavStatus {
	installed: boolean;
	version: string | null;
	daemon_running: boolean;
	daemon_enabled: boolean;
	daemon_ram_mb: number;
	total_ram_mb: number;
	available_ram_mb: number;
	freshclam_running: boolean;
	recommended_ram_mb: number;
}

export interface FirewallLogEntry {
	id: number;
	action: string;
	direction: string | null;
	src_ip: string | null;
	dst_ip: string | null;
	src_port: number | null;
	dst_port: number | null;
	protocol: string | null;
	interface: string | null;
	logged_at: string;
}

export interface FirewallLogResponse {
	logs: FirewallLogEntry[];
	total: number;
	page: number;
	per_page: number;
}

export interface FirewallLogStats {
	blocked_24h: number;
	allowed_24h: number;
	top_blocked_ips: { ip: string; count: number }[];
}

export interface LynisAudit {
	id: number;
	status: string;
	hardening_index: number | null;
	warnings_count: number;
	suggestions_count: number;
	tests_performed: number;
	warnings: unknown[];
	suggestions: unknown[];
	raw_log: string | null;
	started_at: string;
	completed_at: string | null;
	duration_secs: number | null;
	initiated_by: string | null;
}

export interface ClassifiedFinding {
	message: string;
	known_safe: boolean;
	reason: string | null;
}

export interface RootkitScan {
	id: number;
	scanner: string;
	status: string;
	warnings_count: number;
	infected_count: number;
	findings: unknown[];
	raw_output: string | null;
	started_at: string;
	completed_at: string | null;
	duration_secs: number | null;
	initiated_by: string | null;
	classified_findings: ClassifiedFinding[];
	known_safe_count: number;
}

export interface IpBlocklist {
	id: number;
	name: string;
	source_url: string;
	is_active: boolean;
	entries_count: number;
	last_updated: string | null;
	update_frequency_hours: number;
	created_at: string;
}

export interface IpBlocklistEntry {
	id: number;
	blocklist_id: number;
	ip_cidr: string;
	category: string | null;
}

export interface IpCheckResult {
	ip: string;
	is_blocked: boolean;
	matching_lists: string[];
}

export interface BotProtectionRule {
	id: number;
	name: string;
	rule_type: string;
	pattern: string;
	action: string;
	is_active: boolean;
	priority: number;
	rate_limit_rpm: number | null;
	created_at: string;
	/** The one website the rule applies to; null = every website. */
	domain_id: string | null;
	domain: string | null;
	/** manual | activity (one-click block) | ai_block | auto (Auto-protect) | trap (trap URL) */
	source: string;
	note: string | null;
	/** When the rule stops applying (Auto-protect blocks); null = never. */
	expires_at: string | null;
}

export interface WafConfig {
	id: number;
	enabled: boolean;
	ruleset: string;
	paranoia_level: number;
	disabled_rules: string[];
	updated_at: string;
	/** False when nginx has no ModSecurity module (Ubuntu 22.04). */
	module_available?: boolean;
}

export interface WafEvent {
	id: number;
	rule_id: string | null;
	severity: string | null;
	client_ip: string | null;
	request_uri: string | null;
	matched_data: string | null;
	message: string | null;
	domain: string | null;
	action_taken: string;
	created_at: string;
	/** Request method (GET, POST, PUT…). */
	http_method?: string | null;
	/** Every rule that matched (scoring rules left out). */
	rules?: WafRuleHit[];
	/** Plain-language explanation of why the request was blocked. */
	explanation?: string;
	/** The request looks like a real attack: do not allow it. */
	likely_attack?: boolean;
	attack_reasons?: string[];
	matched_variables?: string[];
	/** The narrowest exception that lets this request through. */
	suggested_exception?: WafSuggestedException | null;
	/** Every exception this exact request needs (usually one). */
	suggested_exceptions?: WafSuggestedException[];
	/** A WAF (CRS) decision; bot protection / IP blocklist blocks are not. */
	waf_rule?: boolean;
}

export interface WafRuleHit {
	id: string;
	msg?: string | null;
	severity?: string | null;
	/** The variable that matched, e.g. ARGS:password. */
	variable?: string | null;
	/** Short piece of the matched value (secrets hidden). */
	data?: string | null;
}

export interface WafSuggestedException {
	domain: string | null;
	rule_id: string;
	target: string | null;
	path_prefix: string | null;
}

export interface WafException {
	id: string;
	domain_id: string | null;
	/** null: every website. */
	domain: string | null;
	rule_id: string;
	target: string | null;
	path_prefix: string | null;
	note: string;
	created_by: string | null;
	created_at: string;
}

export interface WafExceptionRequest {
	/** Leave out for every website. */
	domain?: string | null;
	rule_id: string;
	target?: string | null;
	path_prefix?: string | null;
	note?: string | null;
}

export interface WafPreparedException {
	domain_id: string | null;
	domain: string | null;
	hosts: string[];
	rule_id: string;
	target: string | null;
	path_prefix: string | null;
	note: string;
	/** The exact ModSecurity rule that will be written. */
	rule_text: string;
	summary: string;
}

export interface WafEventResponse {
	events: WafEvent[];
	total: number;
	page: number;
	per_page: number;
}

/** One RBL result as the RBL page shows it (/security/rbl/status, /lookup). */
export interface RblVerdict {
	ip_address: string;
	checked_at: string | null;
	/** listed | clean | not_checked (no list answered) | never (no check yet) */
	verdict: 'listed' | 'clean' | 'not_checked' | 'never';
	listed_count?: number;
	total_lists?: number;
	listings?: {
		provider: string;
		listed: boolean;
		detail: string | null;
		failed: boolean;
		delist_url: string | null;
	}[];
}

export interface RblStatus {
	server_ips: string[];
	checks: RblVerdict[];
}

/** A security event type the backend records (Notifications filters). */
export interface SecurityEventType {
	type: string;
	label: string;
}

export interface RblCheck {
	id: number;
	ip_address: string;
	total_lists: number;
	listed_count: number;
	listings: { provider: string; listed: boolean; detail: string | null }[];
	checked_at: string;
}

export interface SuspiciousProcess {
	id: number;
	pid: number;
	user_name: string | null;
	account_id: string | null;
	command: string;
	cpu_pct: number | null;
	mem_pct: number | null;
	reason: string;
	action_taken: string | null;
	detected_at: string;
}

export interface NotificationChannel {
	id: number;
	name: string;
	channel_type: string;
	config: Record<string, unknown>;
	is_active: boolean;
	/** Empty means every event type. */
	event_filters: string[];
	min_severity: string;
	/** Receives the AI Security Guard's critical alerts + approvals. */
	critical_alerts: boolean;
	created_at: string;
	/** Most recent delivery: sent | failed | pending. */
	last_status?: string | null;
	last_error?: string | null;
	last_attempt_at?: string | null;
}

export interface DbScanResult {
	id: number;
	db_type: string;
	status: string;
	total_checks: number;
	warnings_count: number;
	critical_count: number;
	findings: { check: string; severity: string; message: string; recommendation: string | null }[];
	started_at: string;
	completed_at: string | null;
}

export interface SecurityEvent {
	id: number;
	event_type: string;
	severity: string;
	source: string;
	account_id: string | null;
	ip_address: string | null;
	details: Record<string, unknown> | null;
	acknowledged: boolean;
	created_at: string;
}

export interface SecurityEventResponse {
	events: SecurityEvent[];
	total: number;
	page: number;
	per_page: number;
}

// ── Monitoring types ────────────────────────────────────────────────
export interface ServerSnapshot {
	cpu_usage_pct: number;
	ram_usage_pct: number;
	disk_usage_pct: number;
	net_rx_kbs: number;
	net_tx_kbs: number;
	disk_io_read_kbs: number;
	disk_io_write_kbs: number;
	load_avg: number;
	uptime_seconds: number;
}

export interface MetricPoint {
	metric_type: string;
	value: number;
	recorded_at: string;
}

export interface AggregatedMetricPoint {
	metric_type: string;
	value_avg: number;
	value_min: number;
	value_max: number;
	sample_count: number;
	bucket_start: string;
}

export interface ServiceStatus {
	name: string;
	display_name: string;
	active: boolean;
	optional?: boolean;
	enabled?: boolean;
	/** running | down | off (optional) */
	status?: string;
}

/** An optional service that is switched off on purpose (not "down"). */
export function isOffOptional(s: ServiceStatus): boolean {
	return s.status ? s.status === 'off (optional)' : !s.active && !!s.optional;
}

export interface ProcessInfo {
	user: string;
	pid: string;
	cpu: string;
	mem: string;
	command: string;
}

export interface Alert {
	id: number;
	alert_type: string;
	severity: string;
	message: string;
	metadata: Record<string, unknown>;
	acknowledged: boolean;
	acknowledged_by: string | null;
	acknowledged_at: string | null;
	created_at: string;
}

// ── Backup types ────────────────────────────────────────────────────
export interface Backup {
	id: string;
	account_id: string;
	backup_type: string;
	file_path: string | null;
	size_bytes: number | null;
	status: string | null;
	remote_destination: string | null;
	started_at: string | null;
	completed_at: string | null;
	created_at: string;
	error_message: string | null;
	schedule_id: string | null;
	destination_id: string | null;
	remote_status: string | null;
	remote_path: string | null;
	remote_error: string | null;
	backup_mode: string;
	parent_backup_id: string | null;
	snapshot_path: string | null;
}

export interface BackupSchedule {
	id: string;
	account_id: string;
	backup_type: string;
	schedule: string;
	retention_count: number;
	is_active: boolean | null;
	last_run: string | null;
	next_run: string | null;
	created_at: string;
	updated_at: string;
	destination_id: string | null;
	incremental_enabled: boolean | null;
	full_frequency: string | null;
	last_full_at: string | null;
	/** HH:MM in the server's local time zone (daily/weekly/monthly), or null. */
	time_of_day?: string | null;
}

export interface CreateBackupRequest {
	backup_type: string;
	destination_id?: string;
	backup_mode?: string;
}

export interface CreateScheduleRequest {
	backup_type: string;
	schedule: string;
	retention_count?: number;
	destination_id?: string;
	incremental_enabled?: boolean;
	full_frequency?: string;
	time_of_day?: string;
}

export interface UpdateScheduleRequest {
	schedule?: string;
	retention_count?: number;
	is_active?: boolean;
	incremental_enabled?: boolean;
	full_frequency?: string;
	destination_id?: string | null;
	time_of_day?: string | null;
}

// ── Backup Destination types ─────────────────────────────────────────
export interface BackupDestination {
	id: string;
	account_id: string | null;
	name: string;
	dest_type: string;
	is_default: boolean;
	is_verified: boolean;
	last_test_at: string | null;
	last_test_status: string | null;
	last_test_error: string | null;
	created_at: string;
	updated_at: string;
}

export interface CreateBackupDestinationRequest {
	name: string;
	dest_type: string;
	config: Record<string, unknown>;
	is_default?: boolean;
}

export interface UpdateBackupDestinationRequest {
	name?: string;
	config?: Record<string, unknown>;
	is_default?: boolean;
}

// ── Cron job types ───────────────────────────────────────────────────
export interface CronJob {
	id: string;
	account_id: string;
	schedule: string;
	command: string;
	is_enabled: boolean;
	last_run: string | null;
	next_run: string | null;
	last_status: string | null;
	created_at: string;
	updated_at: string;
}

export interface CreateCronJobRequest {
	schedule: string;
	command: string;
}

export interface UpdateCronJobRequest {
	schedule?: string;
	command?: string;
	is_enabled?: boolean;
}

// ── FTP types ─────────────────────────────────────────────────────────
export interface FtpAccount {
	id: string;
	account_id: string;
	username: string;
	home_directory: string;
	quota_mb: number;
	is_active: boolean;
	created_at: string;
	updated_at: string;
}

export interface CreateFtpAccountRequest {
	username: string;
	password: string;
	directory?: string;
	quota_mb?: number;
}

export interface UpdateFtpAccountRequest {
	password?: string;
	directory?: string;
	quota_mb?: number;
	is_active?: boolean;
}

// URL Redirects
export interface UrlRedirect {
	id: string;
	account_id: string;
	domain_id: string;
	source_path: string;
	destination_url: string;
	redirect_type: number;
	is_regex: boolean;
	is_active: boolean;
	/** What the redirect covers. Only `path` exists on Nginx. */
	scope?: RedirectScope | '';
	/** MiraServe variant: the visitor's query string is added to the destination. */
	keep_query?: boolean;
	created_at: string;
	updated_at: string;
}

/**
 * `path` one exact path; `folder` a folder and everything below it; `site`
 * every path, to another host; the last two: one of the site's two names
 * redirects to the other. All but `path` need the MiraServe variant.
 */
export type RedirectScope = 'path' | 'folder' | 'site' | 'www_to_apex' | 'apex_to_www';

export interface CreateRedirectRequest {
	source_path: string;
	destination_url: string;
	redirect_type?: number;
	is_regex?: boolean;
	scope?: RedirectScope;
	keep_query?: boolean;
}

export interface UpdateRedirectRequest {
	source_path?: string;
	destination_url?: string;
	redirect_type?: number;
	is_regex?: boolean;
	is_active?: boolean;
	keep_query?: boolean;
}

// Custom Error Pages
export interface CustomErrorPage {
	id: string;
	account_id: string;
	domain_id: string;
	error_code: number;
	page_path: string;
	is_active: boolean;
	created_at: string;
	updated_at: string;
}

export interface CreateErrorPageRequest {
	error_code: number;
	page_path: string;
}

export interface UpdateErrorPageRequest {
	page_path?: string;
	is_active?: boolean;
}

// Hotlink Protection
export interface HotlinkProtection {
	id: string;
	account_id: string;
	domain_id: string;
	is_enabled: boolean;
	allowed_domains: string[];
	protected_extensions: string;
	redirect_url: string | null;
	allow_empty_referrer: boolean;
	created_at: string;
	updated_at: string;
}

export interface UpdateHotlinkRequest {
	is_enabled?: boolean;
	allowed_domains?: string[];
	protected_extensions?: string;
	redirect_url?: string | null;
	allow_empty_referrer?: boolean;
}

// Directory Privacy
export interface DirectoryPrivacy {
	id: string;
	account_id: string;
	domain_id: string;
	directory_path: string;
	realm_name: string;
	is_active: boolean;
	created_at: string;
	updated_at: string;
}

export interface DirectoryPrivacyUser {
	id: string;
	directory_privacy_id: string;
	username: string;
	created_at: string;
}

export interface CreateDirectoryPrivacyRequest {
	directory_path: string;
	realm_name?: string;
}

export interface UpdateDirectoryPrivacyRequest {
	realm_name?: string;
	is_active?: boolean;
}

export interface AddDirectoryUserRequest {
	username: string;
	password: string;
}

// SSH Keys
export interface SshKey {
	id: string;
	account_id: string;
	name: string;
	public_key: string;
	fingerprint: string;
	key_type: string;
	created_at: string;
}

export interface CreateSshKeyRequest {
	name: string;
	public_key: string;
}

// ── PHP types ─────────────────────────────────────────────────────────
export interface DomainPhpSettings {
	id: string;
	domain_id: string;
	account_id: string;
	memory_limit: string;
	max_execution_time: number;
	max_input_time: number;
	post_max_size: string;
	upload_max_filesize: string;
	max_file_uploads: number;
	max_input_vars: number;
	display_errors: boolean;
	error_reporting: string;
	date_timezone: string;
	session_gc_maxlifetime: number;
	custom_settings: Record<string, string>;
	created_at: string;
	updated_at: string;
}

export interface UpdatePhpSettingsRequest {
	memory_limit?: string;
	max_execution_time?: number;
	max_input_time?: number;
	post_max_size?: string;
	upload_max_filesize?: string;
	max_file_uploads?: number;
	max_input_vars?: number;
	display_errors?: boolean;
	error_reporting?: string;
	date_timezone?: string;
	session_gc_maxlifetime?: number;
	custom_settings?: Record<string, string>;
}

export interface PhpExtension {
	name: string;
}

export interface PhpExtensionsResponse {
	php_version: string;
	extensions: PhpExtension[];
}

// ── PHP Tools types ───────────────────────────────────────────────────
export interface ComposerCommandRequest {
	command: string;
}

export interface PhpToolCommandResponse {
	output: string;
}

export interface PhpToolsCheckResponse {
	has_composer_json: boolean;
	has_composer_lock: boolean;
	has_artisan: boolean;
	has_vendor: boolean;
	document_root: string | null;
	suggested_docroots: string[];
}

export interface UpdateDocRootRequest {
	document_root: string;
}

// ── Disk Usage types ─────────────────────────────────────────────────
export interface DiskOverview {
	total_bytes: number;
	used_bytes: number;
	available_bytes: number;
	usage_pct: number;
	categories: DiskCategory[];
}

export interface DiskCategory {
	name: string;
	path: string;
	size_bytes: number;
	cleanable: boolean;
	/** False for the computed "Other" / "Email" rows (no folder to open). */
	browsable?: boolean;
}

export interface DirectoryEntry {
	name: string;
	path: string;
	size_bytes: number;
	is_dir: boolean;
}

export interface CleanupResult {
	category: string;
	freed_bytes: number;
}

export interface AccountDiskUsage {
	quota_bytes: number;
	used_bytes: number;
	usage_pct: number;
	breakdown: DiskCategory[];
}

// ── API Key types ────────────────────────────────────────────────────
export interface ApiKey {
	id: string;
	account_id: string;
	name: string;
	key_prefix: string;
	permissions: string[];
	last_used_at: string | null;
	last_used_ip: string | null;
	expires_at: string | null;
	is_revoked: boolean;
	created_at: string;
	updated_at: string;
}

export interface ApiKeyCreated extends ApiKey {
	raw_key: string;
}

export interface CreateApiKeyRequest {
	name: string;
	permissions?: string[];
	expires_at?: string;
}

export interface UpdateApiKeyRequest {
	name?: string;
	permissions?: string[];
	expires_at?: string;
}

// ── Docker types ─────────────────────────────────────────────────────
export interface DockerContainer {
	id: string;
	account_id: string;
	name: string;
	image: string;
	tag: string;
	container_id: string | null;
	status: string | null;
	port: number | null;
	container_port: number | null;
	memory_limit_mb: number | null;
	cpu_limit_pct: number | null;
	env_vars: Record<string, unknown> | null;
	volumes: unknown[] | null;
	network_name: string | null;
	restart_policy: string | null;
	/** Container runs as root inside (no tenant uid pin). Never true with bind mounts. */
	run_as_root: boolean;
	source_type: string | null;
	credential_id: string | null;
	git_repo_url: string | null;
	git_branch: string | null;
	dockerfile_path: string | null;
	build_context: string | null;
	deploy_on_push: boolean | null;
	last_build_log: string | null;
	created_at: string | null;
	updated_at: string | null;
}

export interface CreateDockerContainerRequest {
	name: string;
	image: string;
	tag?: string;
	container_port?: number;
	memory_limit_mb?: number;
	cpu_limit_pct?: number;
	env_vars?: Record<string, string>;
	/** `/home/user/data:/data` (bind) or `name:/data` (named volume). */
	volumes?: string[];
	restart_policy?: string;
	/**
	 * Run as root inside the container with a minimal capability set.
	 * Rejected by the backend if any volume is a host bind mount.
	 */
	run_as_root?: boolean;
}

export interface UpdateDockerContainerRequest {
	container_port?: number;
	memory_limit_mb?: number;
	cpu_limit_pct?: number;
	env_vars?: Record<string, string>;
	restart_policy?: string;
}

export interface DockerVolume {
	/** Namespaced Docker volume name, e.g. `amira_<sys_user>_dbdata`. */
	name: string;
	/** The name the user typed when creating the container, e.g. `dbdata`. */
	short_name: string;
	in_use: boolean;
	/** Names of the containers currently mounting this volume. */
	used_by: string[];
}

export interface DockerContainerStats {
	cpu_pct: number;
	memory_usage_mb: number;
	memory_limit_mb: number;
	network_rx_bytes: number;
	network_tx_bytes: number;
}

export interface CreateDockerfileContainerRequest {
	name: string;
	git_repo_url: string;
	git_branch?: string;
	dockerfile_path?: string;
	build_context?: string;
	credential_id?: string;
	deploy_on_push?: boolean;
	container_port?: number;
	memory_limit_mb?: number;
	cpu_limit_pct?: number;
	env_vars?: Record<string, string>;
	volumes?: string[];
	restart_policy?: string;
}

export interface DockerDeployEvent {
	id: string;
	container_id: string;
	trigger: string;
	commit_hash: string | null;
	commit_message: string | null;
	status: string;
	log: string | null;
	started_at: string | null;
	completed_at: string | null;
}

export interface DockerWebhookInfo {
	/** Secret-less delivery URL: `/api/v1/webhooks/docker-deploy/{container_id}`. */
	webhook_url: string;
	/** Deprecated `/deploy/{container_id}/{secret}` form; absent on older backends. */
	legacy_webhook_url?: string;
	/** Provider-agnostic setup prose from the backend; absent on older backends. */
	webhook_instructions?: string;
	webhook_secret: string;
	git_repo_url: string;
	git_branch: string;
	deploy_on_push: boolean;
}

// ── Git Credential types ─────────────────────────────────────────────
export interface GitCredential {
	id: string;
	account_id: string;
	name: string;
	provider: string;
	username: string | null;
	is_verified: boolean;
	last_test_at: string | null;
	last_test_error: string | null;
	created_at: string;
	updated_at: string;
}

export interface CreateGitCredentialRequest {
	name: string;
	provider: string;
	username?: string;
	token: string;
	/** Git server the token is for; required for provider "other". */
	host?: string;
}

export interface UpdateGitCredentialRequest {
	name?: string;
	username?: string;
	token?: string;
}

// ── Git Deploy types ─────────────────────────────────────────────────
export interface DeployEvent {
	id: string;
	app_id: string;
	trigger: string;
	commit_hash: string | null;
	commit_message: string | null;
	status: string;
	log: string | null;
	started_at: string | null;
	completed_at: string | null;
}

export interface SetupGitDeployRequest {
	git_repo_url: string;
	git_branch?: string;
	deploy_on_push?: boolean;
	build_command?: string;
	deploy_command?: string;
}

export interface WebhookInfo {
	/** Secret-less delivery URL: `/api/v1/webhooks/deploy/{app_id}`. */
	webhook_url: string;
	/** Deprecated `/deploy/{app_id}/{secret}` form; absent on older backends. */
	legacy_webhook_url?: string;
	/** Provider-agnostic setup prose from the backend; absent on older backends. */
	webhook_instructions?: string;
	webhook_secret: string;
	git_repo_url: string;
	git_branch: string;
	deploy_on_push: boolean;
	build_command: string | null;
	deploy_command: string | null;
}

// ── Load Balancer types ──────────────────────────────────────────────

export interface LoadBalancer {
	id: string;
	account_id: string;
	domain_id: string;
	name: string;
	strategy: string;
	context_path: string;
	enabled: boolean;
	health_check_enabled: boolean;
	health_check_url: string | null;
	health_check_interval: number | null;
	health_check_timeout: number | null;
	health_check_retries: number | null;
	sticky_sessions: boolean;
	status: string;
	created_at: string;
	updated_at: string;
}

export interface LbBackend {
	id: string;
	lb_id: string;
	address: string;
	weight: number;
	max_connections: number;
	init_timeout: number;
	retry_timeout: number;
	enabled: boolean;
	health_status: string;
	last_health_check: string | null;
	last_health_error: string | null;
	label: string | null;
	created_at: string;
	updated_at: string;
}

export interface LoadBalancerWithBackends extends LoadBalancer {
	backends: LbBackend[];
}

export interface CreateLoadBalancerRequest {
	name: string;
	strategy?: string;
	context_path?: string;
	health_check_enabled?: boolean;
	health_check_url?: string;
	health_check_interval?: number;
	health_check_timeout?: number;
	health_check_retries?: number;
	sticky_sessions?: boolean;
	backends?: CreateLbBackendRequest[];
}

export interface UpdateLoadBalancerRequest {
	name?: string;
	strategy?: string;
	context_path?: string;
	enabled?: boolean;
	health_check_enabled?: boolean;
	health_check_url?: string;
	health_check_interval?: number;
	health_check_timeout?: number;
	health_check_retries?: number;
	sticky_sessions?: boolean;
}

export interface CreateLbBackendRequest {
	address: string;
	weight?: number;
	max_connections?: number;
	init_timeout?: number;
	retry_timeout?: number;
	label?: string;
}

export interface UpdateLbBackendRequest {
	address?: string;
	weight?: number;
	max_connections?: number;
	init_timeout?: number;
	retry_timeout?: number;
	enabled?: boolean;
	label?: string;
}

// ── Email Marketing types ────────────────────────────────────────────

export interface MarketingList {
	id: string;
	account_id: string;
	name: string;
	from_name: string;
	from_email: string;
	reply_to: string | null;
	description: string | null;
	subscriber_count: number;
	created_at: string;
	updated_at: string;
}

export interface CreateMarketingListRequest {
	name: string;
	from_name: string;
	from_email: string;
	reply_to?: string;
	description?: string;
}

export interface UpdateMarketingListRequest {
	name?: string;
	from_name?: string;
	from_email?: string;
	reply_to?: string | null;
	description?: string | null;
}

export interface MarketingSubscriber {
	id: string;
	list_id: string;
	account_id: string;
	email: string;
	first_name: string | null;
	last_name: string | null;
	status: 'subscribed' | 'unsubscribed' | 'bounced' | 'complained';
	custom_fields: Record<string, unknown>;
	tags: string[];
	subscribed_at: string;
	unsubscribed_at: string | null;
	created_at: string;
	updated_at: string;
}

export interface CreateSubscriberRequest {
	email: string;
	first_name?: string;
	last_name?: string;
	custom_fields?: Record<string, unknown>;
	tags?: string[];
}

export interface UpdateSubscriberRequest {
	first_name?: string | null;
	last_name?: string | null;
	status?: string;
	custom_fields?: Record<string, unknown>;
	tags?: string[];
}

export interface MarketingCampaign {
	id: string;
	account_id: string;
	list_id: string;
	name: string;
	subject: string;
	from_name: string;
	from_email: string;
	reply_to: string | null;
	html_body: string | null;
	text_body: string | null;
	status: 'draft' | 'scheduled' | 'sending' | 'sent' | 'paused' | 'cancelled';
	scheduled_at: string | null;
	started_at: string | null;
	finished_at: string | null;
	send_rate: number;
	total_sends: number;
	sent_count: number;
	failed_count: number;
	opened_count: number;
	clicked_count: number;
	bounced_count: number;
	unsubscribed_count: number;
	complained_count: number;
	created_at: string;
	updated_at: string;
}

export interface CreateCampaignRequest {
	list_id: string;
	name: string;
	subject: string;
	from_name: string;
	from_email: string;
	reply_to?: string;
	html_body?: string;
	text_body?: string;
	send_rate?: number;
}

export interface UpdateCampaignRequest {
	name?: string;
	subject?: string;
	from_name?: string;
	from_email?: string;
	reply_to?: string | null;
	html_body?: string | null;
	text_body?: string | null;
	send_rate?: number;
}

export interface ScheduleCampaignRequest {
	scheduled_at?: string;
}

export interface MarketingTemplate {
	id: string;
	account_id: string;
	name: string;
	description: string | null;
	html_body: string;
	created_at: string;
	updated_at: string;
}

export interface CreateTemplateRequest {
	name: string;
	description?: string;
	html_body: string;
}

export interface UpdateTemplateRequest {
	name?: string;
	description?: string | null;
	html_body?: string;
}

export interface CsvImportResult {
	imported: number;
	skipped: number;
	invalid: number;
	errors: string[];
}

export interface CampaignStats {
	campaign: MarketingCampaign;
	open_rate: number;
	click_rate: number;
	bounce_rate: number;
	unsubscribe_rate: number;
}

// Threat map (GET /admin/security/threat-map), same shape as Pro.
export interface GeoCountry {
	code: string;
	name: string;
}

export interface ThreatAttacker {
	ip: string;
	country: GeoCountry | null;
	events: number;
	firewall: number;
	waf: number;
	banned_in: string[];
	last_seen: string | null;
	ports: number[];
	port_count: number;
	domains: string[];
}

export interface ThreatEvent {
	at: string;
	ip: string;
	country: GeoCountry | null;
	kind: 'firewall' | 'waf';
	port: number | null;
	protocol: string | null;
	message: string | null;
	domain: string | null;
}

export interface ThreatGeoipInfo {
	available: boolean;
	edition: string | null;
	attribution: string;
	attribution_url: string;
}

export interface ThreatMap {
	generated_at: string;
	hours: number;
	server: GeoCountry | null;
	server_source: 'setting' | 'geoip';
	totals: {
		events: number;
		unique_ips: number;
		countries: number;
		firewall_blocks: number;
		waf_blocks: number;
		banned_now: number;
	};
	countries: { code: string; name: string; events: number; ips: number }[];
	attackers: ThreatAttacker[];
	events: ThreatEvent[];
	geoip: ThreatGeoipInfo;
}

/** POST /admin/security/geoip: countries of IP addresses (looked up on this server). */
export interface GeoipLookup {
	countries: Record<string, GeoCountry | null>;
	available: boolean;
	attribution: string;
	attribution_url: string;
}

/** How often the security summary goes to the notification channels. */
export type SecuritySummaryFrequency = 'weekly' | 'daily' | 'off';
