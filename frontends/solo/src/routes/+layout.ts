import { browser } from '$app/environment';
import { redirect } from '@sveltejs/kit';
import { isWebmailHost } from '$lib/webmail/host';
import type { LayoutLoad } from './$types';

// Disable SSR globally since this is a SPA served by adapter-static
export const ssr = false;
export const prerender = false;

export const load: LayoutLoad = ({ url }) => {
	// The webmail host serves only the webmail app: any other SPA path there
	// (the panel's routes) goes to /webmail. The vhost redirects `/` itself;
	// this covers client-side navigation and other fallback paths.
	if (browser && isWebmailHost(url.hostname) && !url.pathname.startsWith('/webmail')) {
		redirect(307, '/webmail');
	}
	return {};
};
