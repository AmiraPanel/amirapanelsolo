import { api } from './client';

export interface UpdateInfo {
	id: string;
	version: string;
	release_notes: string | null;
	download_url: string | null;
	checksum_sha256: string | null;
	released_at: string | null;
	detected_at: string;
	status: string;
	error_message: string | null;
	created_at: string;
}

export interface CurrentVersion {
	version: string;
	build_date: string;
	rust_version: string;
}

export interface CheckResult {
	update_available: boolean;
	version?: string;
	download_url?: string;
	release_notes?: string;
	message?: string;
}

export const updatesApi = {
	list: async (): Promise<UpdateInfo[]> => {
		const result = await api.get<{ updates: UpdateInfo[] }>('/admin/updates');
		return result.updates;
	},
	check: () => api.post<CheckResult>('/admin/updates/check'),
	current: () => api.get<CurrentVersion>('/admin/updates/current')
};
