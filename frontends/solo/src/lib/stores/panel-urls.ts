/**
 * Panel URLs store — fetches hostname, webmail URL, and MCP URLs from the
 * public `/api/v1/branding/panel-urls` endpoint once and caches them for the
 * lifetime of the SPA session.
 *
 * All values fall back to sensible defaults derived from `window.location` so
 * the UI never shows empty strings.
 */

export interface PanelUrls {
	hostname: string;
	panel_port: string;
	webmail_url: string;
	mcp_url: string;
	connector_url: string;
	loaded: boolean;
}

function buildDefaults(): PanelUrls {
	const host = typeof window !== 'undefined' ? window.location.hostname : 'localhost';
	const port = typeof window !== 'undefined' ? window.location.port || '3080' : '3080';
	return {
		hostname: host,
		panel_port: port,
		// panel.example.com -> webmail.example.com (the server API gives the exact one)
		webmail_url: `https://webmail.${host.split('.').length > 2 ? host.split('.').slice(1).join('.') : host}`,
		mcp_url: `https://${host}/api/v1/mcp`,
		connector_url: `https://${host}/api/v1/mcp`,
		loaded: false
	};
}

let cached: PanelUrls | null = null;
let fetchPromise: Promise<PanelUrls> | null = null;

/**
 * Get the panel URLs. The first call triggers a fetch; subsequent calls
 * return the cached result immediately (or await the in-flight request).
 */
export async function getPanelUrls(): Promise<PanelUrls> {
	if (cached) return cached;
	if (fetchPromise) return fetchPromise;

	fetchPromise = (async () => {
		const defaults = buildDefaults();
		try {
			const res = await fetch('/api/v1/branding/panel-urls');
			if (res.ok) {
				const data = await res.json();
				cached = {
					hostname: data.hostname || defaults.hostname,
					panel_port: data.panel_port || defaults.panel_port,
					webmail_url: data.webmail_url || defaults.webmail_url,
					mcp_url: data.mcp_url || defaults.mcp_url,
					connector_url: data.connector_url || defaults.connector_url,
					loaded: true
				};
				return cached;
			}
		} catch {
			// Network error — fall through to defaults.
		}
		cached = { ...defaults, loaded: true };
		return cached;
	})();

	return fetchPromise;
}

/**
 * Synchronously return the cached panel URLs, or defaults if not yet loaded.
 * Useful for initial render before the async fetch completes.
 */
export function getPanelUrlsSync(): PanelUrls {
	return cached ?? buildDefaults();
}
