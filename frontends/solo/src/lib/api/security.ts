import { api } from './client';
import type {
	FirewallStatus,
	FirewallRuleRequest,
	Fail2banStatus,
	AuditLogResponse,
	SecurityDashboard,
	VirusScan,
	ScanHistoryResponse,
	QuarantinedFile,
	ScanSchedule,
	FirewallLogResponse,
	FirewallLogStats,
	LynisAudit,
	RootkitScan,
	IpBlocklist,
	IpBlocklistEntry,
	IpCheckResult,
	BotProtectionRule,
	WafConfig,
	WafEventResponse,
	RblCheck,
	RblStatus,
	RblVerdict,
	SecurityEventType,
	SuspiciousProcess,
	NotificationChannel,
	DbScanResult,
	SecurityEventResponse,
	ClamavStatus,
	ThreatMap,
	GeoipLookup,
	SecuritySummaryFrequency
} from '$lib/types';

/** Create/update body of a bot protection rule. Solo (nginx) only has block and allow. */
export interface BotRuleRequest {
	name: string;
	rule_type: string;
	pattern: string;
	action?: 'block' | 'allow' | string;
	priority?: number;
	/** The one website the rule applies to; null = every website. */
	domain_id?: string | null;
}

export const securityApi = {
	// Firewall
	firewallStatus: () => api.get<FirewallStatus>('/admin/firewall/status'),

	firewallToggle: (enabled: boolean) =>
		api.post<FirewallStatus>('/admin/firewall/toggle', { enabled }),

	firewallAddRule: (data: FirewallRuleRequest) =>
		api.post<{ success: boolean }>('/admin/firewall/rules', data),

	firewallDeleteRule: (ruleNumber: number) =>
		api.del<{ deleted: boolean }>('/admin/firewall/rules', { rule_number: ruleNumber }),

	// Fail2ban
	fail2banStatus: () => api.get<Fail2banStatus>('/admin/fail2ban/status'),

	fail2banUnban: (jail: string, ip: string) =>
		api.post<{ unbanned: boolean }>('/admin/fail2ban/unban', { jail, ip }),

	// Fail2ban never-ban list (`ips` starts with the fixed loopback entries)
	fail2banWhitelist: () => api.get<{ ips: string[]; system: string[] }>('/admin/fail2ban/whitelist'),
	fail2banWhitelistAdd: (ip: string) =>
		api.post<{ ips: string[]; system: string[] }>('/admin/fail2ban/whitelist/add', { ip }),
	fail2banWhitelistRemove: (ip: string) =>
		api.post<{ ips: string[]; system: string[] }>('/admin/fail2ban/whitelist/remove', { ip }),

	// ClamAV (legacy wrapper — enhanced_scan returns VirusScan)
	scanDirectory: (path: string) =>
		api.post<VirusScan>('/admin/security/scan', { path }),

	// Audit Log
	auditLog: (params?: {
		action?: string;
		resource_type?: string;
		account_id?: string;
		page?: number;
		per_page?: number;
	}) => {
		const searchParams = new URLSearchParams();
		if (params?.action) searchParams.set('action', params.action);
		if (params?.resource_type) searchParams.set('resource_type', params.resource_type);
		if (params?.account_id) searchParams.set('account_id', params.account_id);
		if (params?.page) searchParams.set('page', params.page.toString());
		if (params?.per_page) searchParams.set('per_page', params.per_page.toString());
		const qs = searchParams.toString();
		return api.get<AuditLogResponse>(`/admin/audit-log${qs ? `?${qs}` : ''}`);
	},

	// ── Enhanced Security ──────────────────────────────────────────

	// Dashboard
	dashboard: () => api.get<SecurityDashboard>('/admin/security/dashboard'),

	// Enhanced scanning
	enhancedScan: (path: string, quarantine: boolean = false) =>
		api.post<VirusScan>('/admin/security/scan', { path, quarantine }),
	scanHistory: (page = 1, per_page = 20) =>
		api.get<ScanHistoryResponse>(`/admin/security/scan/history?page=${page}&per_page=${per_page}`),
	listQuarantine: () => api.get<QuarantinedFile[]>('/admin/security/quarantine'),
	quarantineAction: (id: number, action: string) =>
		api.post<{ success: boolean }>(`/admin/security/quarantine/${id}/action`, { action }),
	listSchedules: () => api.get<ScanSchedule[]>('/admin/security/scan/schedules'),
	createSchedule: (data: { scan_path: string; frequency: string; quarantine_on_detect?: boolean }) =>
		api.post<ScanSchedule>('/admin/security/scan/schedules', data),
	updateSchedule: (id: number, data: { scan_path: string; frequency: string; quarantine_on_detect?: boolean }) =>
		api.put<ScanSchedule>(`/admin/security/scan/schedules/${id}`, data),
	deleteSchedule: (id: number) =>
		api.del<void>(`/admin/security/scan/schedules/${id}`),

	// ClamAV management
	clamavStatus: () => api.get<ClamavStatus>('/admin/security/clamav/status'),
	clamavInstall: () => api.post<{ success: boolean; message: string }>('/admin/security/clamav/install', {}),
	clamavEnableDaemon: () => api.post<{ success: boolean; message: string }>('/admin/security/clamav/daemon/enable', {}),
	clamavDisableDaemon: () => api.post<{ success: boolean; message: string }>('/admin/security/clamav/daemon/disable', {}),

	// Firewall logs
	firewallLogs: (params?: { page?: number; per_page?: number; action?: string; src_ip?: string }) => {
		const sp = new URLSearchParams();
		if (params?.page) sp.set('page', params.page.toString());
		if (params?.per_page) sp.set('per_page', params.per_page.toString());
		if (params?.action) sp.set('action', params.action);
		if (params?.src_ip) sp.set('src_ip', params.src_ip);
		const qs = sp.toString();
		return api.get<FirewallLogResponse>(`/admin/firewall/logs${qs ? `?${qs}` : ''}`);
	},
	firewallLogStats: () => api.get<FirewallLogStats>('/admin/firewall/logs/stats'),

	// Threat map (countries are looked up on the server, never sent out)
	threatMap: (hours: number, since?: string) => {
		const sp = new URLSearchParams({ hours: String(hours) });
		if (since) sp.set('since', since);
		return api.get<ThreatMap>(`/admin/security/threat-map?${sp}`);
	},
	setThreatMapLocation: (country: { code: string; name: string } | null) =>
		api.put<void>('/admin/security/threat-map/location', { country }),
	// Countries of up to 500 addresses, from the server's own GeoIP database.
	geoip: (ips: string[]) => api.post<GeoipLookup>('/admin/security/geoip', { ips }),

	// Lynis
	runLynis: () => api.post<LynisAudit>('/admin/security/lynis/run', {}),
	lynisLatest: () => api.get<LynisAudit | null>('/admin/security/lynis/latest'),
	lynisHistory: () => api.get<LynisAudit[]>('/admin/security/lynis/history'),
	lynisById: (id: number) => api.get<LynisAudit>(`/admin/security/lynis/${id}`),

	// Rootkit
	runRootkitScan: (scanner: string) =>
		api.post<RootkitScan>('/admin/security/rootkit/scan', { scanner }),
	rootkitLatest: () => api.get<RootkitScan | null>('/admin/security/rootkit/latest'),
	rootkitHistory: () => api.get<RootkitScan[]>('/admin/security/rootkit/history'),

	// IP Blocklist
	listBlocklists: () => api.get<IpBlocklist[]>('/admin/security/blocklists'),
	createBlocklist: (data: { name: string; source_url: string; update_frequency_hours?: number }) =>
		api.post<IpBlocklist>('/admin/security/blocklists', data),
	updateBlocklist: (id: number, data: { name: string; source_url: string; update_frequency_hours?: number; is_active?: boolean }) =>
		api.put<IpBlocklist>(`/admin/security/blocklists/${id}`, data),
	// `warning`: saved, but the web server does not enforce it yet (MiraServe
	// applies its address lists again every minute).
	toggleBlocklist: (id: number, active: boolean) =>
		api.post<IpBlocklist & { warning?: string }>(`/admin/security/blocklists/${id}/toggle`, { active }),
	deleteBlocklist: (id: number) => api.del<{ deleted: boolean; warning?: string }>(`/admin/security/blocklists/${id}`),
	refreshBlocklist: (id: number) =>
		api.post<{ success: boolean; entries_loaded: number; skipped?: number; warning?: string }>(`/admin/security/blocklists/${id}/refresh`, {}),
	blocklistEntries: (id: number, page = 1, per_page = 50) =>
		api.get<{ entries: IpBlocklistEntry[]; total: number }>(`/admin/security/blocklists/${id}/entries?page=${page}&per_page=${per_page}`),
	checkIp: (ip: string) =>
		api.post<IpCheckResult>('/admin/security/ip-check', { ip }),

	// Bot Protection
	listBotRules: () => api.get<BotProtectionRule[]>('/admin/security/bot-protection/rules'),
	createBotRule: (data: BotRuleRequest) =>
		api.post<BotProtectionRule>('/admin/security/bot-protection/rules', data),
	updateBotRule: (id: number, data: BotRuleRequest) =>
		api.put<BotProtectionRule>(`/admin/security/bot-protection/rules/${id}`, data),
	deleteBotRule: (id: number) => api.del<{ deleted: boolean; warning?: string }>(`/admin/security/bot-protection/rules/${id}`),
	toggleBotRule: (id: number, active: boolean) =>
		api.post<{ id: number; is_active: boolean; warning?: string }>(`/admin/security/bot-protection/rules/${id}/toggle`, { active }),
	applyBotRules: () => api.post<{ success: boolean }>('/admin/security/bot-protection/apply', {}),

	// WAF
	getWafConfig: () => api.get<WafConfig>('/admin/security/waf/config'),
	updateWafConfig: (data: { enabled?: boolean; paranoia_level?: number; disabled_rules?: string[] }) =>
		api.put<WafConfig>('/admin/security/waf/config', data),
	wafEvents: (page = 1, per_page = 50) =>
		api.get<WafEventResponse>(`/admin/security/waf/events?page=${page}&per_page=${per_page}`),
	disableWafRule: (ruleId: string) =>
		api.post<void>(`/admin/security/waf/rules/${ruleId}/disable`, {}),
	enableWafRule: (ruleId: string) =>
		api.post<void>(`/admin/security/waf/rules/${ruleId}/enable`, {}),

	// RBL
	runRblCheck: () => api.post<RblCheck[]>('/admin/security/rbl/check', {}),
	rblLatest: () => api.get<RblCheck | null>('/admin/security/rbl/latest'),
	rblHistory: () => api.get<RblCheck[]>('/admin/security/rbl/history'),
	/** One latest check per server IP, with verdicts and removal links. */
	rblStatus: () => api.get<RblStatus>('/admin/security/rbl/status'),
	/** Check any public IP now (not stored). */
	rblLookup: (ip: string) => api.post<RblVerdict>('/admin/security/rbl/lookup', { ip }),

	// Process Monitor
	suspiciousProcesses: () =>
		api.get<SuspiciousProcess[]>('/admin/security/processes/suspicious'),
	killProcess: (pid: number) =>
		api.post<{ success: boolean }>('/admin/security/processes/kill', { pid }),

	// Notifications
	listNotificationChannels: () =>
		api.get<NotificationChannel[]>('/admin/security/notifications/channels'),
	createNotificationChannel: (data: { name: string; channel_type: string; config: Record<string, unknown>; event_filters?: string[]; min_severity?: string; is_active?: boolean; critical_alerts?: boolean }) =>
		api.post<NotificationChannel>('/admin/security/notifications/channels', data),
	updateNotificationChannel: (id: number, data: { name: string; channel_type: string; config: Record<string, unknown>; event_filters?: string[]; min_severity?: string; is_active?: boolean; critical_alerts?: boolean }) =>
		api.put<NotificationChannel>(`/admin/security/notifications/channels/${id}`, data),
	deleteNotificationChannel: (id: number) =>
		api.del<void>(`/admin/security/notifications/channels/${id}`),
	testNotificationChannel: (id: number) =>
		api.post<{ success: boolean }>(`/admin/security/notifications/channels/${id}/test`, {}),

	// Security summary (daily/weekly digest to every active channel)
	securitySummary: () =>
		api.get<{ frequency: SecuritySummaryFrequency }>('/admin/security/notifications/summary'),
	setSecuritySummary: (frequency: SecuritySummaryFrequency) =>
		api.put<{ frequency: SecuritySummaryFrequency }>('/admin/security/notifications/summary', { frequency }),
	sendSecuritySummary: () =>
		api.post<{ sent_to_channels: number }>('/admin/security/notifications/summary/send', {}),

	// DB Scanner
	runDbScan: (db_type: string) =>
		api.post<DbScanResult>('/admin/security/db-scan', { db_type }),
	dbScanLatest: (db_type: string) =>
		api.get<DbScanResult | null>(`/admin/security/db-scan/latest/${db_type}`),

	// Security Events
	securityEvents: (params?: { page?: number; per_page?: number; severity?: string; event_type?: string; acknowledged?: boolean }) => {
		const sp = new URLSearchParams();
		if (params?.page) sp.set('page', params.page.toString());
		if (params?.per_page) sp.set('per_page', params.per_page.toString());
		if (params?.severity) sp.set('severity', params.severity);
		if (params?.event_type) sp.set('event_type', params.event_type);
		if (params?.acknowledged !== undefined) sp.set('acknowledged', params.acknowledged.toString());
		const qs = sp.toString();
		return api.get<SecurityEventResponse>(`/admin/security/events${qs ? `?${qs}` : ''}`);
	},
	acknowledgeEvents: (event_ids: number[]) =>
		api.post<{ acknowledged: number }>('/admin/security/events/acknowledge', { event_ids }),
	acknowledgeAllEvents: () =>
		api.post<{ acknowledged: number }>('/admin/security/events/acknowledge-all', {}),
	/** The event types the backend really sends (notification filters, labels). */
	securityEventTypes: () =>
		api.get<{ event_types: SecurityEventType[]; severities: string[] }>(
			'/admin/security/events/types'
		),

	// Audit Log Purge
	purgeAuditLog: (olderThanDays?: number) => {
		const qs = olderThanDays != null ? `?older_than_days=${olderThanDays}` : '';
		return api.del<{ deleted: number; older_than_days: number }>(`/admin/audit-log${qs}`);
	}
};
