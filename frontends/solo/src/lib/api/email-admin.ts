import { api } from './client';

export interface QueueEntry {
	queue_id: string;
	sender: string;
	recipients: string[];
	size: number;
	arrival_time: string;
	status: string;
	reason: string | null;
}

export interface MailLogEntry {
	timestamp: string;
	from: string;
	to: string;
	/** sent | bounced | deferred | rejected (rejected = refused at SMTP time). */
	status: string;
	relay: string;
	delay: string;
	/** The server's answer, raw. */
	detail: string;
	/**
	 * mail = accepted by this server (delivered, retrying or bounced);
	 * refused = refused at the door before anything was accepted — relay
	 * bots, spoofed senders, blocklists, unknown recipients.
	 */
	kind?: MailLogKind;
	/** delivered | deferred | bounced, or why it was refused (relay_attempt, spoofed_sender, …). */
	category?: string;
	/** The answer in plain words, for common answers. */
	reason?: string | null;
}

export type MailLogKind = 'mail' | 'refused';

/** Counts over the stretch of log a search read (every filter but `kind`). */
export interface MailLogSummary {
	mail: number;
	refused: number;
	refused_by_category: Record<string, number>;
}

export interface MailLogSearchResult {
	entries: MailLogEntry[];
	summary: MailLogSummary;
}

/**
 * The search answer with counts. A server older than the kind/summary
 * fields (or the browser demo's recorded data) answers with the bare list:
 * classify by status and count what came back.
 */
export function toMailLogSearchResult(raw: MailLogSearchResult | MailLogEntry[]): MailLogSearchResult {
	if (!Array.isArray(raw)) return raw;
	const summary: MailLogSummary = { mail: 0, refused: 0, refused_by_category: {} };
	const entries = raw.map((e) => {
		const kind: MailLogKind =
			e.kind ?? (e.status.toLowerCase().startsWith('reject') ? 'refused' : 'mail');
		const category = e.category ?? (kind === 'refused' ? 'other' : e.status.toLowerCase());
		if (kind === 'refused') {
			summary.refused += 1;
			summary.refused_by_category[category] = (summary.refused_by_category[category] ?? 0) + 1;
		} else {
			summary.mail += 1;
		}
		return { ...e, kind, category };
	});
	return { entries, summary };
}

export interface RspamdStats {
	scanned: number;
	spam_count: number;
	ham_count: number;
	actions: Record<string, number>;
}

export interface DkimDomainStatus {
	domain_id: string;
	domain: string;
	has_dkim: boolean;
	selector?: string;
	public_key?: string;
	dns_record?: string;
	created_at?: string;
}

// --- New email admin types ---

export interface RelayerEntry {
	sasl_username: string;
	message_count: number;
	last_seen: string;
	source_ips: string[];
}

export interface SentSummary {
	sender: string;
	total_sent: number;
	total_bounced: number;
	total_deferred: number;
	recipients: string[];
	last_sent: string;
}

export interface MailStatistics {
	totals: {
		sent: number;
		bounced: number;
		deferred: number;
		rejected: number;
		total: number;
	};
	hourly_breakdown: { hour: string; sent: number; bounced: number; deferred: number }[];
	top_senders: { address: string; count: number }[];
	top_recipients: { address: string; count: number }[];
	rspamd: { scanned: number; spam: number; ham: number; greylist: number } | null;
}

export interface DomainFilter {
	id: string;
	domain: string;
	filter_type: string;
	notes: string | null;
	created_at: string;
}

export interface CountryFilter {
	id: string;
	country_code: string;
	country_name: string;
	filter_type: string;
	created_at: string;
}

export interface CountryCode {
	code: string;
	name: string;
}

export interface GreylistConfig {
	id: number;
	enabled: boolean;
	expire_hours: number;
	timeout_minutes: number;
	updated_at: string;
}

export interface WhitelistEntry {
	id: string;
	domain: string;
	created_at: string;
}

export interface PermissionScanResult {
	dirs_scanned: number;
	files_scanned: number;
	issues: { path: string; issue_type: string; expected: string; actual: string }[];
	total_issues: number;
}

export interface RepairResult {
	fixed_count: number;
	errors: string[];
}

export interface TroubleshootResult {
	email: string;
	checks: { name: string; status: string; detail: string }[];
	overall_status: string;
}

// ── Sending Limits (services::mail_limits) ─────────────────────────

export interface SendingSettings {
	enabled: boolean;
	/** Recipients per hour / day for each mailbox (-1 = unlimited). */
	mailbox_hour: number;
	mailbox_day: number;
	/** Recipients per hour / day for the whole server (-1 = unlimited). */
	server_hour: number;
	server_day: number;
	auto_pause: boolean;
}

export interface SendingLimit {
	email: string;
	/** null = the default, -1 = unlimited. */
	per_hour: number | null;
	per_day: number | null;
	paused: boolean;
	reason: string | null;
	updated_at?: string;
}

export interface HeldSender {
	sender: string;
	messages: number;
	recipients: number;
	oldest: string;
	newest: string;
	sample_recipients: string[];
	mailbox: boolean;
}

export interface TopSender {
	sender: string;
	sent: number;
	bounced: number;
	deferred: number;
	recipients: number;
}

export interface SendingStatus {
	settings: SendingSettings;
	overrides: SendingLimit[];
	held: HeldSender[];
	top_senders_1h: TopSender[];
	top_senders_24h: TopSender[];
	plugin_installed: boolean;
}

// ── Login Protection (services::mail_login_guard) ──────────────────

export type LoginLockMode = 'known_ips' | 'webmail_only';

export interface LoginSettings {
	failures: number;
	ips: number;
	auto_lock: 'weak' | 'always' | 'off';
	lock_hours: number;
}

export interface LoginMailboxRow {
	id: string;
	email: string;
	failures_24h: number;
	ips_24h: number;
	last_failure: string | null;
	last_login: string | null;
	last_login_ip: string | null;
	last_login_country: string | null;
	attack_detected_at: string | null;
	login_lock: LoginLockMode | null;
	login_lock_until: string | null;
	login_lock_reason: string | null;
	password_weak: boolean | null;
	under_attack: boolean;
}

export interface LoginSecurityList {
	mailboxes: LoginMailboxRow[];
	under_attack: number;
	locked: number;
	settings: LoginSettings;
}

export interface LoginHourRow {
	hour: string;
	failures: number;
	ips: number;
	sample_ips: string[];
}

export interface LoginIpRow {
	ip: string;
	protocol: string;
	country: string | null;
	first_seen: string;
	last_seen: string;
	logins: number;
}

export interface LoginMailboxDetail extends LoginMailboxRow {
	hours: LoginHourRow[];
	logins: LoginIpRow[];
	/** Source addresses this mailbox is locked for (wrong passwords from a shared address). */
	address_locks: MailAddressLock[];
}

// ── Shared addresses (services::mail_shared_ip) ────────────────────

/** A mailbox locked for one source address. */
export interface MailAddressLock {
	email: string;
	ip: string;
	locked_until: string;
	failures: number;
	reason: string;
	created_at: string;
}

export type MailSharedDecision = 'not_shared' | 'shared' | 'spraying';

/** One source address with successful logins in the window. */
export interface MailSharedAddress {
	ip: string;
	decision: MailSharedDecision;
	good_logins: number;
	mailboxes: number;
	unknown_user_failures: number;
	wrong_password_failures: number;
	failing_mailboxes: number;
	detail: { unknown?: Record<string, number>; wrong?: Record<string, number>; protocols?: string[] };
	decided_at: string;
	updated_at: string;
}

export interface MailSharedNotice {
	ip: string;
	subject: string;
	kind: 'unknown_user' | 'mailbox_locked' | 'spraying';
	failures: number;
	message: string;
	created_at: string;
}

export interface MailSharedSettings {
	enabled: boolean;
	logins: number;
	mailboxes: number;
	window_hours: number;
	failures: number;
	lock_hours: number;
}

export interface MailSharedStatus {
	settings: MailSharedSettings;
	addresses: MailSharedAddress[];
	locks: MailAddressLock[];
	notices: MailSharedNotice[];
	state_file_updated: string | null;
}

export const emailAdminApi = {
	// Mail Queue
	listQueue: () => api.get<QueueEntry[]>('/admin/email/queue'),
	flushQueue: () => api.post<{ flushed: boolean }>('/admin/email/queue/flush'),
	deleteQueueEntry: (queueId: string) =>
		api.del<{ deleted: boolean }>(`/admin/email/queue/${queueId}`),
	purgeQueue: () => api.post<{ purged: boolean }>('/admin/email/queue/purge'),

	// Delivery Logs
	searchLogs: (params?: {
		from?: string;
		to?: string;
		status?: string;
		/** all (default) | mail | refused */
		kind?: 'all' | MailLogKind;
		limit?: number;
	}) => {
		const query = new URLSearchParams();
		if (params?.from) query.set('from', params.from);
		if (params?.to) query.set('to', params.to);
		if (params?.status) query.set('status', params.status);
		if (params?.kind) query.set('kind', params.kind);
		if (params?.limit) query.set('limit', String(params.limit));
		query.set('summary', 'true');
		return api
			.get<MailLogSearchResult | MailLogEntry[]>(`/admin/email/logs?${query.toString()}`)
			.then(toMailLogSearchResult);
	},

	// Rspamd
	getSpamStats: () => api.get<RspamdStats>('/admin/email/spam/stats'),
	getGreylisting: () => api.get<Record<string, unknown>>('/admin/email/spam/greylisting'),

	// DKIM
	listDkim: () => api.get<DkimDomainStatus[]>('/admin/email/dkim'),

	// Relayers
	listRelayers: (params?: { hours?: number; limit?: number }) => {
		const query = new URLSearchParams();
		if (params?.hours) query.set('hours', String(params.hours));
		if (params?.limit) query.set('limit', String(params.limit));
		const qs = query.toString();
		return api.get<RelayerEntry[]>(`/admin/email/relayers${qs ? '?' + qs : ''}`);
	},

	// Sent Summary
	getSentSummary: (params?: { hours?: number; limit?: number }) => {
		const query = new URLSearchParams();
		if (params?.hours) query.set('hours', String(params.hours));
		if (params?.limit) query.set('limit', String(params.limit));
		const qs = query.toString();
		return api.get<SentSummary[]>(`/admin/email/sent-summary${qs ? '?' + qs : ''}`);
	},

	// Mail Statistics
	getStatistics: (params?: { hours?: number }) => {
		const query = new URLSearchParams();
		if (params?.hours) query.set('hours', String(params.hours));
		const qs = query.toString();
		return api.get<MailStatistics>(`/admin/email/stats${qs ? '?' + qs : ''}`);
	},

	// Domain Filters
	listDomainFilters: () => api.get<DomainFilter[]>('/admin/email/filters/domains'),
	createDomainFilter: (data: { domain: string; filter_type: string; notes?: string }) =>
		api.post<DomainFilter>('/admin/email/filters/domains', data),
	deleteDomainFilter: (id: string) =>
		api.del<{ deleted: boolean }>(`/admin/email/filters/domains/${id}`),

	// Country Filters
	listCountryFilters: () => api.get<CountryFilter[]>('/admin/email/filters/countries'),
	createCountryFilter: (data: { country_code: string; country_name: string }) =>
		api.post<CountryFilter>('/admin/email/filters/countries', data),
	deleteCountryFilter: (id: string) =>
		api.del<{ deleted: boolean }>(`/admin/email/filters/countries/${id}`),
	getCountryCodes: () => api.get<CountryCode[]>('/admin/email/filters/countries/codes'),

	// Greylisting
	getGreylistConfig: () => api.get<GreylistConfig>('/admin/email/greylisting/config'),
	updateGreylistConfig: (data: { enabled: boolean; expire_hours: number; timeout_minutes: number }) =>
		api.put<GreylistConfig>('/admin/email/greylisting/config', data),
	listGreylistWhitelist: () => api.get<WhitelistEntry[]>('/admin/email/greylisting/whitelist'),
	addGreylistWhitelist: (data: { domain: string }) =>
		api.post<WhitelistEntry>('/admin/email/greylisting/whitelist', data),
	removeGreylistWhitelist: (id: string) =>
		api.del<{ deleted: boolean }>(`/admin/email/greylisting/whitelist/${id}`),

	// Mailbox Permissions
	scanPermissions: () => api.post<PermissionScanResult>('/admin/email/mailbox/permissions/scan'),
	repairPermissions: () => api.post<RepairResult>('/admin/email/mailbox/permissions/repair'),

	// Troubleshooter
	troubleshoot: (data: { email: string }) =>
		api.post<TroubleshootResult>('/admin/email/troubleshoot', data),

	// Sending Limits
	getSending: () => api.get<SendingStatus>('/admin/email/sending'),
	saveSendingSettings: (data: SendingSettings) =>
		api.put<SendingSettings>('/admin/email/sending/settings', data),
	setSendingLimit: (data: SendingLimit) => api.put<SendingLimit>('/admin/email/sending/limits', data),
	removeSendingLimit: (email: string) =>
		api.del<{ removed: boolean }>(`/admin/email/sending/limits?email=${encodeURIComponent(email)}`),
	setSendingPaused: (email: string, paused: boolean, reason?: string) =>
		api.post<{ paused: boolean }>('/admin/email/sending/pause', { email, paused, reason }),
	actOnHeld: (sender: string, action: 'release' | 'delete') =>
		api.post<{ messages: number }>('/admin/email/sending/held', { sender, action }),

	// Login Protection
	listLoginSecurity: (all = false) =>
		api.get<LoginSecurityList>(`/admin/email/login-security${all ? '?all=true' : ''}`),
	saveLoginSettings: (data: LoginSettings) =>
		api.put<LoginSettings>('/admin/email/login-security/settings', data),
	getLoginDetail: (id: string) => api.get<LoginMailboxDetail>(`/admin/email/login-security/${id}`),
	getSharedAddresses: () => api.get<MailSharedStatus>('/admin/email/login-security/shared-addresses'),
	saveSharedAddressSettings: (data: MailSharedSettings) =>
		api.put<MailSharedSettings>('/admin/email/login-security/shared-addresses/settings', data),
	unlockMailboxAddress: (email: string, ip?: string) =>
		api.del<{ lifted: number }>(
			`/admin/email/login-security/address-locks?email=${encodeURIComponent(email)}${ip ? `&ip=${encodeURIComponent(ip)}` : ''}`
		),
	checkMailboxPassword: (id: string) =>
		api.post<{ password_weak: boolean | null }>(`/admin/email/login-security/${id}/check-password`),
	setLoginLock: (id: string, mode: LoginLockMode | null, hours?: number | null) =>
		api.post<LoginMailboxDetail>(`/admin/email/login-security/${id}/lock`, { mode, hours: hours ?? null })
};
