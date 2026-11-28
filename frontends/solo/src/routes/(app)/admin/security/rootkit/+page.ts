import type { PageLoad } from './$types';
import { redirect } from '@sveltejs/kit';
import { api } from '$lib/api/client';
import type { User } from '$lib/stores/auth';

export const load: PageLoad = async () => {
	const user = await api.get<User>('/auth/me');
	if (user.role !== 'admin') throw redirect(302, '/');
};
