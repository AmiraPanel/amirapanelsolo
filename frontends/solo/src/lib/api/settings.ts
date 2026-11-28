import { api } from './client';

export type PanelSettings = Record<string, Record<string, string>>;

export const settingsApi = {
	getAll: () => api.get<PanelSettings>('/admin/settings'),
	update: (settings: Record<string, string>) =>
		api.put<{ updated: number }>('/admin/settings', settings)
};

export interface PhpVersionInfo {
	version: string;
	installed: boolean;
	active: boolean;
	is_default: boolean;
}

export interface PhpVersionsResponse {
	versions: PhpVersionInfo[];
	default_version: string;
}

export const phpVersionsApi = {
	listVersions: () => api.get<PhpVersionsResponse>('/admin/php/versions'),
	installVersion: (version: string) =>
		api.post<{ success: boolean }>('/admin/php/versions/install', { version }),
	uninstallVersion: (version: string) =>
		api.post<{ success: boolean }>('/admin/php/versions/uninstall', { version }),
	setDefault: (version: string) =>
		api.post<{ success: boolean }>('/admin/php/versions/default', { version })
};
