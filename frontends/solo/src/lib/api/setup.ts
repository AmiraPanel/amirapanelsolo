import { api } from './client';

export interface SetupStatus {
	completed: boolean;
}

export interface StepHostnameData {
	hostname: string;
	admin_email?: string;
}

export interface StepDnsProviderData {
	dns_provider: 'self_managed' | 'cloudflare';
}

export interface StepNameserversData {
	ns1: string;
	ns2: string;
}

export interface StepCloudflareData {
	cf_api_token: string;
	proxy_default?: boolean;
	auto_setup_on_create?: boolean;
}

export interface StepPlanData {
	name: string;
	disk_mb: number;
	bandwidth_mb: number;
	domains: number;
	email_accounts: number;
	databases: number;
}

export interface StepMcpResponse {
	success: boolean;
	step: number;
	api_key: string;
	mcp_url: string;
	connector_url: string;
	hostname: string;
}

export interface SyncDnsResponse {
	success: boolean;
	synced: number;
	/** Records that failed or were left unchanged because Cloudflare holds something else there. */
	errors: string[];
	/** Records deliberately not written (names that belong to the rest of the zone). */
	notes?: string[];
}

export interface ProvisionSslResponse {
	success: boolean;
	ssl_issued: boolean;
	message: string;
}

export interface CompleteResponse {
	completed: boolean;
	hostname?: string;
	panel_url?: string;
	login_email?: string | null;
}

export interface SetupDefaults {
	hostname: string;
	admin_email: string;
}

export const setupApi = {
	getStatus: () => api.get<SetupStatus>('/setup/status'),
	getDefaults: () => api.get<SetupDefaults>('/setup/defaults'),
	stepHostname: (data: StepHostnameData) => api.post('/setup/steps/hostname', data),
	stepDnsProvider: (data: StepDnsProviderData) => api.post('/setup/steps/dns-provider', data),
	stepNameservers: (data: StepNameserversData) => api.post('/setup/steps/nameservers', data),
	stepCloudflare: (data: StepCloudflareData) => api.post('/setup/steps/cloudflare', data),
	stepPlan: (data: StepPlanData) => api.post('/setup/steps/plan', data),
	stepMcp: () => api.post<StepMcpResponse>('/setup/steps/mcp'),
	syncDns: () => api.post<SyncDnsResponse>('/setup/steps/sync-dns'),
	provisionSsl: () => api.post<ProvisionSslResponse>('/setup/steps/provision-ssl'),
	complete: () => api.post<CompleteResponse>('/setup/complete')
};
