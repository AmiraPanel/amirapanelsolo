/**
 * Which web server this install runs: MiraServe (the default of a new
 * install since 1.29.0) or Nginx (docs/MIRASERVE.md).
 *
 * `GET /api/v1/admin/web-server` is asked once per session. On Nginx — and
 * whenever the answer cannot be read — nothing is unsupported and the panel
 * looks exactly as before.
 */
import { api } from '$lib/api/client';

export interface UnsupportedFeature {
	/** Stable key, e.g. `redirects`. */
	key: string;
	/** Name shown to the user, e.g. "Redirects". */
	name: string;
	/** What MiraServe would need to offer it. */
	needs: string;
}

export interface WebServerInfo {
	server: 'nginx' | 'miraserve';
	staging: boolean;
	unsupported: UnsupportedFeature[];
	/** Sites MiraServe refused at the last apply: "site <name>: <reason>". */
	rejected_sites: string[];
	/** Things a site runs without (a custom error page that is gone…). */
	site_warnings: string[];
	/** MiraServe: a password protects a whole site, never one folder. */
	whole_site_privacy_only?: boolean;
	/** MiraServe 0.1.3 or later: a site's HTTPS redirect can be turned off. */
	plain_http?: boolean;
}

const NGINX: WebServerInfo = { server: 'nginx', staging: false, unsupported: [], rejected_sites: [], site_warnings: [] };

/** The one wording used by the API (422) and the panel for a missing feature. */
export const VARIANT_UNAVAILABLE = 'not available with MiraServe yet';

let cached: WebServerInfo | null = null;
let pending: Promise<WebServerInfo> | null = null;

export async function getWebServer(force = false): Promise<WebServerInfo> {
	if (cached && !force) return cached;
	if (pending && !force) return pending;
	pending = (async () => {
		let result: WebServerInfo;
		try {
			const info = await api.get<WebServerInfo>('/admin/web-server');
			result = info && info.server === 'miraserve' ? { ...NGINX, ...info } : NGINX;
			cached = result;
		} catch {
			// Not an admin, outside the admin IP allowlist (403), an older
			// backend, the demo: behave as Nginx for THIS call only — never
			// cached, so a later call (another network, a fresh login) asks
			// again.
			result = NGINX;
		}
		pending = null;
		return result;
	})();
	return pending;
}

/** Pages that are one feature: path prefix → feature key. */
const VARIANT_PAGES: [string, string][] = [
	['/hotlink-protection', 'hotlink'],
	['/directory-privacy', 'directory_privacy'],
	['/admin/cache', 'cache'],
	['/admin/security/waf', 'waf'],
	['/admin/security/bot-protection', 'bot_protection'],
	['/admin/security/ip-blocklist', 'ip_rules']
];

/** The unsupported feature a page belongs to, or null. */
export function variantFeatureForPath(path: string, info: WebServerInfo | null): UnsupportedFeature | null {
	if (!info || info.server !== 'miraserve') return null;
	const hit = VARIANT_PAGES.find(([prefix]) => path === prefix || path.startsWith(prefix + '/'));
	if (!hit) return null;
	return info.unsupported.find((f) => f.key === hit[1]) ?? null;
}
