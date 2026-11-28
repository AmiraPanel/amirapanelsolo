import { redirect } from '@sveltejs/kit';
import { api } from '$lib/api/client';
import type { User } from '$lib/stores/auth';
import type { PageLoad } from './$types';

export const load: PageLoad = async () => {
	try {
		const user = await api.get<User>('/auth/me');
		if (user.role !== 'admin') {
			throw redirect(302, '/');
		}
	} catch (err) {
		if (err && typeof err === 'object' && 'status' in err) throw err;
		throw redirect(302, '/login');
	}
};
