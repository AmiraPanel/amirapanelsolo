import { api } from './client';
import type { PhpVersionInfo, PhpVersionsResponse } from './settings';
import type {
	DomainPhpSettings,
	UpdatePhpSettingsRequest,
	PhpExtensionsResponse
} from '$lib/types';

export type { PhpVersionInfo, PhpVersionsResponse };

export const phpApi = {
	getSettings: (domainId: string) =>
		api.get<DomainPhpSettings>(`/domains/${domainId}/php/settings`),

	updateSettings: (domainId: string, data: UpdatePhpSettingsRequest) =>
		api.put<DomainPhpSettings>(`/domains/${domainId}/php/settings`, data),

	resetSettings: (domainId: string) =>
		api.post<DomainPhpSettings>(`/domains/${domainId}/php/settings/reset`, {}),

	listExtensions: (domainId: string) =>
		api.get<PhpExtensionsResponse>(`/domains/${domainId}/php/extensions`),

	/** GET /api/v1/admin/php/versions — all known versions with install status. */
	listVersions: () => api.get<PhpVersionsResponse>('/admin/php/versions')
};

/** PHP Hardening per account (admin; services::php_hardening). */
export interface PhpHardeningAccount {
	account_id: string;
	username: string;
	system_username: string;
	php_hardened: boolean;
	/** The websites this account's switch covers (they share its PHP-FPM pool). */
	sites?: string[];
}

export interface PhpHardeningOverview {
	disabled_functions: string[];
	accounts: PhpHardeningAccount[];
	/** An account created later starts hardened. */
	harden_new_accounts?: boolean;
}

export const phpHardeningApi = {
	overview: () => api.get<PhpHardeningOverview>('/admin/php/hardening'),
	set: (accountId: string, on: boolean) =>
		api.put<{ php_hardened: boolean; message: string }>(`/admin/php/hardening/accounts/${accountId}`, { on }),
	setNewAccounts: (on: boolean) =>
		api.put<{ harden_new_accounts: boolean }>('/admin/php/hardening/new-accounts', { on })
};

/**
 * Shown in version pickers while the real list loads, and if the admin
 * versions endpoint is unavailable. Never authoritative — the backend rejects
 * a version that is not actually installed.
 */
export const FALLBACK_PHP_VERSIONS = ['8.1', '8.2', '8.3', '8.4'];

/**
 * Installed PHP versions for a picker, plus the server default.
 * Degrades to FALLBACK_PHP_VERSIONS rather than leaving the picker empty.
 */
export async function loadPhpVersionOptions(): Promise<{
	versions: string[];
	defaultVersion: string;
}> {
	try {
		const res = await phpApi.listVersions();
		const installed = res.versions.filter((v) => v.installed).map((v) => v.version);
		const versions = installed.length > 0 ? installed : FALLBACK_PHP_VERSIONS;
		const defaultVersion = versions.includes(res.default_version)
			? res.default_version
			: versions[0];
		return { versions, defaultVersion };
	} catch {
		return { versions: FALLBACK_PHP_VERSIONS, defaultVersion: '8.3' };
	}
}
