import { redirect } from '@sveltejs/kit';
import { auth } from '$lib/stores/auth';
import type { PageLoad } from './$types';

// The print-ready analytics report (opened in a new tab from Analytics):
// outside the app layout so the printout is only the report. The access
// token lives in memory, so a new tab restores the session like the app
// layout does.
export const ssr = false;

export const load: PageLoad = async () => {
	if (!(await auth.checkAuth())) {
		throw redirect(302, '/login');
	}
	return {};
};
