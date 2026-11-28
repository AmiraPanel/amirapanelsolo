import type { LayoutLoad } from './$types';
import { redirect } from '@sveltejs/kit';
import { auth } from '$lib/stores/auth';

export const ssr = false;

export const load: LayoutLoad = async ({ fetch }) => {
	try {
		const response = await fetch('/api/v1/setup/status');
		if (response.ok) {
			const data = await response.json();
			if (data.completed) {
				// Setup already done, redirect to dashboard
				throw redirect(302, '/');
			}
		}
	} catch (err) {
		// Re-throw redirects
		if (err && typeof err === 'object' && 'status' in err) {
			throw err;
		}
		// If the endpoint fails (e.g. network error), allow access to setup
		// so users can still proceed
	}

	if (!(await auth.checkAuth())) {
		throw redirect(302, '/login');
	}

	return {};
};
