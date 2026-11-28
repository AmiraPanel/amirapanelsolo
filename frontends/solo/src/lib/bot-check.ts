// Optional bot check (Cloudflare Turnstile) on the password form. The widget
// (bot-check.svelte) puts its one-time token here; the login request takes it
// with `botCheckHeaders()`, which also asks the widget for a fresh token,
// since each one can be used once.

let token = '';
let refresh: (() => void) | null = null;

export function setBotCheckToken(value: string) {
	token = value;
}

/** The widget on the page registers how to get a fresh token (null on leave). */
export function setBotCheckRefresh(fn: (() => void) | null) {
	refresh = fn;
	if (!fn) token = '';
}

/** Headers for the login request: the token, if the widget has one. */
export function botCheckHeaders(): Record<string, string> {
	if (!token) return {};
	const headers = { 'X-Turnstile-Token': token };
	token = '';
	setTimeout(() => refresh?.(), 0);
	return headers;
}

export interface LoginOptions {
	turnstile_site_key: string | null;
	bot_check_required: boolean;
}

/** What the login page needs to know before showing the form. */
export async function loadLoginOptions(): Promise<LoginOptions> {
	try {
		const res = await fetch('/api/v1/branding/login-options');
		if (res.ok) return await res.json();
	} catch {
		// The form works without it.
	}
	return { turnstile_site_key: null, bot_check_required: false };
}
