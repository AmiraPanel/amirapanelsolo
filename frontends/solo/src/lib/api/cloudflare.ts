import { api } from './client';
import type {
	DomainCfConfig,
	SetupCloudflareRequest,
	UpdateCloudflareRequest,
	GlobalCfConfig,
	SetGlobalCfTokenRequest,
	UpdateGlobalCfRequest,
	DdnsConfig,
	UpdateDdnsRequest
} from '$lib/types';

export const cloudflareApi = {
	getConfig: (domainId: string) =>
		api.get<DomainCfConfig | null>(`/domains/${domainId}/cloudflare`),

	setup: (domainId: string, req: SetupCloudflareRequest) =>
		api.post<DomainCfConfig>(`/domains/${domainId}/cloudflare`, req),

	update: (domainId: string, req: UpdateCloudflareRequest) =>
		api.put<DomainCfConfig>(`/domains/${domainId}/cloudflare`, req),

	remove: (domainId: string) =>
		api.del<{ deleted: boolean }>(`/domains/${domainId}/cloudflare`),

	sync: (domainId: string) =>
		api.post<DomainCfConfig>(`/domains/${domainId}/cloudflare/sync`, {}),

	// Cloudflare protection: proxy + origin lockdown (live Cloudflare records)
	getProtection: (domainId: string) =>
		api.get<CfProtectionStatus>(`/domains/${domainId}/cloudflare/protection`),

	setProxy: (domainId: string, enabled: boolean) =>
		api.put<CfProxyOutcome>(`/domains/${domainId}/cloudflare/protection/proxy`, { enabled }),

	setLockdown: (domainId: string, enabled: boolean) =>
		api.put<CfProtectionStatus>(`/domains/${domainId}/cloudflare/protection/lockdown`, { enabled }),

	// DDNS (admin only)
	getDdns: () => api.get<DdnsConfig>('/admin/ddns'),

	updateDdns: (req: UpdateDdnsRequest) => api.put<DdnsConfig>('/admin/ddns', req),

	// Global Cloudflare config (admin only)
	getGlobalConfig: () =>
		api.get<GlobalCfConfig | null>('/admin/cloudflare'),

	setGlobalToken: (req: SetGlobalCfTokenRequest) =>
		api.post<GlobalCfConfig>('/admin/cloudflare', req),

	updateGlobalConfig: (req: UpdateGlobalCfRequest) =>
		api.put<GlobalCfConfig>('/admin/cloudflare', req),

	removeGlobalConfig: () =>
		api.del<{ deleted: boolean }>('/admin/cloudflare'),

	verifyGlobalToken: () =>
		api.post<GlobalCfConfig>('/admin/cloudflare/verify', {})
};

// ── Cloudflare protection (domain page) ──────────────────────────────

/** A website record (domain or www, A/AAAA/CNAME) as Cloudflare has it. */
export interface CfWebRecord {
	name: string;
	record_type: string;
	content: string;
	proxied: boolean;
}

export interface CfProtectionStatus {
	domain_id: string;
	domain: string;
	linked: boolean;
	zone: string | null;
	records: CfWebRecord[];
	lockdown: boolean;
	real_ip_ready: boolean;
	can_enable_lockdown: boolean;
	/** Every website record goes through Cloudflare. */
	proxied: boolean;
	can_change_proxy: boolean;
	lockdown_blockers: string[];
	problems: string[];
	next_step: string | null;
}

export interface CfProxyOutcome {
	changed: string[];
	failed: string[];
	lockdown_removed: boolean;
	status: CfProtectionStatus;
}

// ── Cloudflare page: zones, linking, token check ─────────────────────

export type CfTokenSource = 'global';

export interface CfZoneDomain {
	domain_id: string;
	domain: string;
	owner: string | null;
	linked: boolean;
	linked_elsewhere: string | null;
	enabled: boolean;
	token_source: string | null;
	last_sync_at: string | null;
	sync_status: string | null;
	last_sync_error: string | null;
	managed_records: number;
}

export interface CfZoneRow {
	id: string;
	name: string;
	status: string;
	paused: boolean;
	zone_type: string;
	plan: string;
	name_servers: string[];
	original_name_servers: string[];
	permissions: string[];
	account_id: string | null;
	account_name: string | null;
	ns_ok: boolean;
	can_edit_dns: boolean;
	record_count: number | null;
	managed_records: number;
	domains: CfZoneDomain[];
	linked: boolean;
	last_sync_at: string | null;
}

export interface CfZoneFetchError {
	message: string;
	ip_blocked: boolean;
	blocked_ip: string | null;
}

export interface CfZonesResponse {
	source: CfTokenSource;
	token_set: boolean;
	zones: CfZoneRow[];
	total: number;
	counts_complete: boolean;
	fetched_at: string | null;
	error: CfZoneFetchError | null;
}

export interface CfDesiredRecord {
	record_type: string;
	name: string;
	content: string;
	ttl: number;
	proxied: boolean;
	priority: number | null;
}

export type CfPlanAction =
	| { action: 'create' }
	| { action: 'adopt'; cf_record_id: string }
	| { action: 'update'; cf_record_id: string; current: string }
	| { action: 'in_sync'; cf_record_id: string }
	| { action: 'conflict'; existing: string[]; replaceable: boolean; parking?: string }
	| { action: 'replace'; cf_record_ids: string[]; replaces: string[] }
	| { action: 'skip'; reason: string };

export type CfPlanItem = { record: CfDesiredRecord; kind: string } & CfPlanAction;

export interface CfPlanSummary {
	create: number;
	adopt: number;
	update: number;
	in_sync: number;
	conflict: number;
	replace: number;
	skip: number;
}

export interface CfDomainPlan {
	domain_id: string;
	domain: string;
	zone_id: string;
	zone: string;
	linked: boolean;
	token_source: string;
	summary: CfPlanSummary;
	items: CfPlanItem[];
}

export interface CfApplyOutcome {
	domain_id: string | null;
	domain: string;
	zone: string;
	created: string[];
	adopted: string[];
	updated: string[];
	in_sync: number;
	conflicts: string[];
	replaced: string[];
	skipped: string[];
	failed: string[];
}

export interface CfPermissionState {
	id: string;
	label: string;
	scope: 'zone' | 'account';
	template_key: string | null;
	template_type: string;
	state: 'granted' | 'missing' | 'unknown';
	detail: string | null;
}

export interface CfFeatureReport {
	feature: 'dns' | 'zones' | 'tunnel' | 'access';
	label: string;
	ok: boolean | null;
	missing: string[];
	unknown: string[];
}

export interface CfTokenReport {
	valid: boolean;
	status: string | null;
	token_id: string | null;
	token_kind: 'user' | 'account' | null;
	expires_on: string | null;
	ip_blocked: boolean;
	blocked_ip: string | null;
	ip_filter: { allowed: string[]; denied: string[] } | null;
	permissions_source: 'token_details' | 'zone_permissions' | 'none';
	permissions: CfPermissionState[];
	features: CfFeatureReport[];
	zones_visible: number | null;
	egress: { ipv4: string | null; ipv6: string | null };
	create_token_url: string;
	guide: string[];
	messages: string[];
}

export interface CfZoneName {
	name: string;
	source: CfTokenSource;
}

export interface CfZoneSuggestion {
	zone: string | null;
	source: 'global' | null;
	creates_zone: string | null;
	message: string | null;
}

export type CfCleanupAction =
	| { action: 'delete' }
	| { action: 'update_spf'; new_content: string }
	| { action: 'leave'; reason: string }
	| { action: 'gone' };

export type CfCleanupCandidate = {
	id: string;
	cf_record_id: string;
	record_type: string;
	name: string;
	kind: string;
	origin: 'created' | 'adopted' | 'merged' | 'legacy';
	current_content: string | null;
	default_selected: boolean;
} & CfCleanupAction;

export interface CfCleanupPreview {
	applies: boolean;
	zone: string | null;
	default_on: boolean;
	candidates: CfCleanupCandidate[];
	error: string | null;
}

export const cloudflareZonesApi = {
	zones: (refresh = false) =>
		api.get<CfZonesResponse>(`/admin/cloudflare/zones${refresh ? '?refresh=true' : ''}`),

	preview: (zoneId: string, domainIds: string[]) =>
		api.post<CfDomainPlan[]>(`/admin/cloudflare/zones/${encodeURIComponent(zoneId)}/preview`, {
			domain_ids: domainIds
		}),

	/** `replace`: hostnames whose replaceable conflicts the user agreed to replace. */
	apply: (zoneId: string, domainIds: string[], replace: string[] = []) =>
		api.post<CfApplyOutcome[]>(`/admin/cloudflare/zones/${encodeURIComponent(zoneId)}/apply`, {
			domain_ids: domainIds,
			replace
		}),

	unlink: (domainId: string) =>
		api.post<{ unlinked: boolean }>(`/admin/cloudflare/domains/${domainId}/unlink`, {}),

	tokenCheck: (req: { token?: string; features?: string[] }) =>
		api.post<CfTokenReport>('/admin/cloudflare/token-check', req),

	zoneNames: () => api.get<CfZoneName[]>('/admin/cloudflare/zone-names'),

	zoneSuggestion: (domain: string) =>
		api.get<CfZoneSuggestion>(
			`/admin/cloudflare/zone-suggestion?domain=${encodeURIComponent(domain)}`
		),

	cleanupPreview: (domainId: string) =>
		api.get<CfCleanupPreview>(`/domains/${domainId}/cloudflare/cleanup`)
};
