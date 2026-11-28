/**
 * "Open webmail" from the panel (the server owner): ask the panel
 * for a single-use SSO link and open it in a new tab.
 *
 * The tab is opened synchronously inside the click (popup blockers allow
 * that) and pointed at the link once it arrives; if no tab could be opened,
 * the current tab navigates instead.
 */
import { toast } from 'svelte-sonner';
import { emailApi } from '$lib/api/email';
import { ApiRequestError } from '$lib/api/client';

function isSsoUrl(raw: string): boolean {
	try {
		const u = new URL(raw);
		return (u.protocol === 'https:' || u.protocol === 'http:') && u.pathname.startsWith('/webmail/sso');
	} catch {
		return false;
	}
}

export async function openWebmailSso(domainId: string, accountId: string, email?: string): Promise<void> {
	let win: Window | null = null;
	try {
		win = window.open('', '_blank');
	} catch {
		win = null;
	}
	if (win) {
		try {
			// noopener by hand: the webmail tab must not reach back into the panel.
			win.opener = null;
			win.document.title = 'Opening webmail…';
			win.document.body.style.cssText = 'font:14px system-ui,sans-serif;color:#64748b;display:grid;place-items:center;height:100vh;margin:0';
			win.document.body.textContent = `Opening webmail${email ? ` for ${email}` : ''}…`;
		} catch {
			// cosmetic only
		}
	}
	try {
		const { url } = await emailApi.webmailLogin(domainId, accountId);
		if (!isSsoUrl(url)) throw new Error('The panel returned an unexpected webmail link.');
		if (win && !win.closed) win.location.replace(url);
		else window.location.assign(url);
	} catch (err) {
		if (win && !win.closed) win.close();
		let msg = err instanceof Error ? err.message : 'Could not open webmail';
		if (err instanceof ApiRequestError) {
			if (err.status === 409) msg = 'This mailbox is disabled. Enable it to open webmail.';
			else if (err.status === 403) msg = err.message || "You don't have access to this mailbox.";
		}
		toast.error(msg);
	}
}
