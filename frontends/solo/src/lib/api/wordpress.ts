import { api } from './client';
import type {
	WordPressInstall,
	InstallWordPressRequest,
	WpOverview,
	WpPlugin,
	WpPluginAction,
	WpThemeAction,
	WpActionResult,
	WpSecurityCheck,
	WpJob,
	WpList
} from '$lib/types';

export const wordpressApi = {
	/** Every WordPress site on the server with its last security check. */
	listAll: () => api.get<WpList>('/wordpress'),

	listInstalls: (domainId: string) =>
		api.get<WordPressInstall[]>(`/domains/${domainId}/wordpress`),

	getInstall: (domainId: string, wpId: string) =>
		api.get<WordPressInstall>(`/domains/${domainId}/wordpress/${wpId}`),

	install: (domainId: string, req: InstallWordPressRequest) =>
		api.post<WordPressInstall>(`/domains/${domainId}/wordpress/install`, req),

	deleteInstall: (domainId: string, wpId: string) =>
		api.del<{ deleted: boolean }>(`/domains/${domainId}/wordpress/${wpId}`),

	updateCore: (domainId: string, wpId: string) =>
		api.post<WordPressInstall>(`/domains/${domainId}/wordpress/${wpId}/update`),

	listPlugins: (domainId: string, wpId: string) =>
		api.get<unknown[]>(`/domains/${domainId}/wordpress/${wpId}/plugins`),

	/** Register WordPress sites the panel does not know yet (one domain). */
	detectInstalls: (domainId: string) =>
		api.post<{ found: WordPressInstall[] }>(`/domains/${domainId}/wordpress/detect`),

	/** The same on every domain. */
	detectAll: () => api.post<{ found: WordPressInstall[] }>('/wordpress/detect'),

	// ── WP Toolkit (per install, by install id) ────────────────────────
	// The Solo Full endpoints are in wordpress-full.ts.
	overview: (wpId: string) => api.get<WpOverview>(`/wordpress/${wpId}/overview`),

	/** One-time wp-admin login link (valid 60 s). */
	login: (wpId: string) => api.post<{ url: string }>(`/wordpress/${wpId}/login`),

	plugins: (wpId: string) => api.get<WpPlugin[]>(`/wordpress/${wpId}/plugins`),
	pluginAction: (wpId: string, action: WpPluginAction, names: string[]) =>
		api.post<{ results: WpActionResult[] }>(`/wordpress/${wpId}/plugins/action`, { action, names }),
	pluginsUpdateAll: (wpId: string) =>
		api.post<{ results: WpActionResult[] }>(`/wordpress/${wpId}/plugins/update-all`),

	themes: (wpId: string) => api.get<WpPlugin[]>(`/wordpress/${wpId}/themes`),
	themeAction: (wpId: string, action: WpThemeAction, names: string[]) =>
		api.post<{ results: WpActionResult[] }>(`/wordpress/${wpId}/themes/action`, { action, names }),

	security: (wpId: string) =>
		api.get<{ checks: WpSecurityCheck[]; full: boolean }>(`/wordpress/${wpId}/security`),
	securityFix: (wpId: string, ids: string[]) =>
		api.post<{ checks: WpSecurityCheck[]; failed?: { id: string; error: string }[] }>(`/wordpress/${wpId}/security/fix`, { ids }),

	setSearchEngines: (wpId: string, blocked: boolean) =>
		api.post<{ blocked: boolean }>(`/wordpress/${wpId}/search-engines`, { blocked }),

	job: (wpId: string) => api.get<WpJob | null>(`/wordpress/${wpId}/job`)
};
