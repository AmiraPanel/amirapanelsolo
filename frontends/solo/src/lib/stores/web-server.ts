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
	/**
	 * MiraServe 0.1.11 or later: IP blocklists and Bot Protection rules are
	 * enforced as address lists and refusal rules.
	 */
	address_lists?: boolean;
	/** MiraServe could not be asked what it supports: changes are kept and applied when it answers. */
	probe_failed?: boolean;
	/** An older MiraServe: the blocklists that are on stay enforced, but cannot be changed. */
	blocklists_read_only?: boolean;
	/** Bot Protection rules MiraServe does not enforce, and why. `shadowed_by_allow`: a
	 * block an earlier server-wide "allow" rule lets through (as on Nginx). */
	rules_not_enforced?: { rule_id: number; name: string; reason: string; shadowed_by_allow?: boolean }[];
	/** A switch between the web servers runs (changes are refused meanwhile). */
	switching?: boolean;
}

/** Sent on `window` whenever a fresh answer was read: `detail` is it. */
export const WEB_SERVER_EVENT = 'amira:web-server';
/** Sent on `window` when a change was refused because a switch runs (423). */
export const SWITCH_RUNNING_EVENT = 'amira:switch-running';

const NGINX: WebServerInfo = { server: 'nginx', staging: false, unsupported: [], rejected_sites: [], site_warnings: [] };

/** The one wording used by the API (422) and the panel for a missing feature. */
export const VARIANT_UNAVAILABLE = 'not available with MiraServe yet';

let cached: WebServerInfo | null = null;
let pending: Promise<WebServerInfo> | null = null;

/**
 * Ask the panel without the Nginx fallback: a failed request (the panel
 * restarting during a switch, 502) throws, so a poller asks again instead
 * of reading "Nginx, no switch". A fresh answer is cached and announced.
 */
export async function fetchWebServer(): Promise<WebServerInfo> {
	const info = await api.get<WebServerInfo>('/admin/web-server');
	const result: WebServerInfo = info && info.server === 'miraserve' ? { ...NGINX, ...info } : { ...NGINX, switching: !!info?.switching };
	cached = result;
	// Every holder of an older answer (the layout's banner) follows.
	if (typeof window !== 'undefined') window.dispatchEvent(new CustomEvent(WEB_SERVER_EVENT, { detail: result }));
	return result;
}

export async function getWebServer(force = false): Promise<WebServerInfo> {
	if (cached && !force) return cached;
	if (pending && !force) return pending;
	pending = (async () => {
		let result: WebServerInfo;
		try {
			result = await fetchWebServer();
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
