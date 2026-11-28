import { getPanelUrls } from '$lib/stores/panel-urls';
import { isDevHost, isWebmailHost } from '$lib/webmail/host';
import type { LayoutLoad } from './$types';

/**
 * On the panel host, `/webmail…` belongs on the webmail host
 * (`https://webmail.<zone>/webmail…`): redirect there before anything mounts.
 * On a webmail host (or a local dev host) the app renders here.
 */
export const load: LayoutLoad = async ({ url }) => {
	const host = url.hostname;
	if (isWebmailHost(host) || isDevHost(host)) return { redirectTo: null as string | null };

	const urls = await getPanelUrls();
	let target: URL;
	try {
		target = new URL(urls.webmail_url);
	} catch {
		return { redirectTo: null as string | null };
	}
	// Never loop: a webmail URL that points back at this host renders here.
	if (target.hostname.toLowerCase() === host.toLowerCase()) return { redirectTo: null as string | null };

	const redirectTo = `${target.origin}${url.pathname}${url.search}${url.hash}`;
	window.location.replace(redirectTo);
	return { redirectTo };
};
