import { api } from './client';
import type {
	DiskOverview,
	DirectoryEntry,
	CleanupResult,
	AccountDiskUsage
} from '$lib/types';

// ---------------------------------------------------------------------------
// Admin API
// ---------------------------------------------------------------------------

export const diskUsageAdminApi = {
	overview: () => api.get<DiskOverview>('/admin/disk-usage'),

	browse: (path: string) =>
		api.get<DirectoryEntry[]>(`/admin/disk-usage/browse?path=${encodeURIComponent(path)}`),

	cleanup: (category: string) =>
		api.post<CleanupResult>('/admin/disk-usage/cleanup', { category })
};

// ---------------------------------------------------------------------------
// User API
// ---------------------------------------------------------------------------

export const diskUsageApi = {
	accountUsage: () => api.get<AccountDiskUsage>('/disk-usage'),

	browse: (path: string) =>
		api.get<DirectoryEntry[]>(`/disk-usage/browse?path=${encodeURIComponent(path)}`)
};
