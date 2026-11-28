import { redirect } from '@sveltejs/kit';
import { get } from 'svelte/store';
import { auth } from '$lib/stores/auth';
import { api } from '$lib/api/client';
import type { LayoutLoad } from './$types';

export const ssr = false;

export const load: LayoutLoad = async ({ fetch, url }) => {
	// Check if first-run setup is needed (public endpoint, no auth required)
	try {
		const setupRes = await fetch('/api/v1/setup/status');
		if (setupRes.ok) {
			const setupData = await setupRes.json();
			if (!setupData.completed) {
				throw redirect(302, '/setup');
			}
		}
	} catch (err) {
		// Re-throw redirects
		if (err && typeof err === 'object' && 'status' in err) {
			throw err;
		}
		// If the setup endpoint fails, continue normally
	}

	// Restore the in-memory access token from the HttpOnly refresh session,
	// then validate it and fetch the current profile.
	const valid = await auth.checkAuth();
	const target = url.pathname + url.search;
	if (!valid) {
		// Keep the requested page so the login page can return to it instead
		// of always landing on the dashboard. An idle-timeout sign-out says so.
		const params = new URLSearchParams();
		if (api.signedOutReason === 'idle') params.set('reason', 'idle');
		if (target && target !== '/') params.set('redirect', target);
		const query = params.toString();
		throw redirect(302, `/login${query ? `?${query}` : ''}`);
	}

	// Settings → Security → "Enforce 2FA" and this account has none: nothing
	// else until it is set up (the API refuses everything else anyway).
	if (get(auth).user?.two_factor_setup_required) {
		throw redirect(302, `/2fa-setup?redirect=${encodeURIComponent(target)}`);
	}
};
