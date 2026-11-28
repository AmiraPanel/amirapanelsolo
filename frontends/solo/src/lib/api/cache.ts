import { api } from './client';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface ServerCacheStats {
	total_size_bytes: number;
	total_files: number;
	public_cache_enabled: boolean;
	private_cache_enabled: boolean;
}

export interface DomainCacheUsage {
	domain_id: string;
	domain: string;
	size_bytes: number;
}

export interface AccountCacheUsage {
	account_id: string;
	username: string;
	total_size_bytes: number;
	domains: DomainCacheUsage[];
}

export interface DomainCacheSettings {
	id: string;
	domain_id: string;
	account_id: string;
	cache_enabled: boolean;
	private_cache_enabled: boolean;
	expire_in_seconds: number;
	private_expire_seconds: number;
	max_cache_obj_size: number;
	no_cache_urls: string[];
	created_at: string;
	updated_at: string;
}

export interface DomainCacheInfo {
	settings: DomainCacheSettings;
	size_bytes: number;
}

export interface UpdateCacheSettingsRequest {
	cache_enabled?: boolean;
	private_cache_enabled?: boolean;
	expire_in_seconds?: number;
	private_expire_seconds?: number;
	max_cache_obj_size?: number;
	no_cache_urls?: string[];
}

export interface GlobalCacheToggleRequest {
	enable_public?: boolean;
	enable_private?: boolean;
}

// ---------------------------------------------------------------------------
// Admin API
// ---------------------------------------------------------------------------

export const cacheAdminApi = {
	getStats: () => api.get<ServerCacheStats>('/admin/cache'),

	purgeAll: () => api.post<{ purged: boolean }>('/admin/cache/purge'),

	getUsage: () => api.get<AccountCacheUsage[]>('/admin/cache/usage'),

	toggleGlobal: (data: GlobalCacheToggleRequest) =>
		api.put<{ updated: boolean }>('/admin/cache/global', data)
};

// ---------------------------------------------------------------------------
// Domain API
// ---------------------------------------------------------------------------

export const cacheDomainApi = {
	get: (domainId: string) => api.get<DomainCacheInfo>(`/domains/${domainId}/cache`),

	update: (domainId: string, data: UpdateCacheSettingsRequest) =>
		api.put<DomainCacheSettings>(`/domains/${domainId}/cache`, data),

	purge: (domainId: string) =>
		api.post<{ purged: boolean }>(`/domains/${domainId}/cache/purge`)
};
