/**
 * Webmail lives on its own origin (`webmail.<zone>` or `wm.<zone>`) so its
 * host-only session cookie never mixes with the panel's.
 */
export function isWebmailHost(hostname: string): boolean {
	const h = hostname.toLowerCase();
	return h.startsWith('webmail.') || h.startsWith('wm.');
}

/** Local development hosts serve webmail directly (no redirect). */
export function isDevHost(hostname: string): boolean {
	const h = hostname.toLowerCase();
	return h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || h === '::1' || h.endsWith('.localhost');
}

/**
 * The webmail app URL on the webmail host, from the panel's configured
 * webmail URL (`https://webmail.example.com`), e.g. `/webmail/login?email=…`.
 */
export function webmailAppUrl(webmailUrl: string, path = '/webmail'): string {
	try {
		const u = new URL(webmailUrl);
		return `${u.origin}${path}`;
	} catch {
		return `${webmailUrl.replace(/\/+$/, '')}${path}`;
	}
}
