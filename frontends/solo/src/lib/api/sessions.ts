import { api } from './client';

export interface Session {
	id: string;
	user_agent: string | null;
	ip_address: string | null;
	created_at: string;
	last_active_at: string | null;
}

export const sessionsApi = {
	list: () => api.get<Session[]>('/auth/sessions'),
	revoke: (id: string) => api.del<void>(`/auth/sessions/${id}`),
	revokeAll: () => api.del<{ message: string; revoked_count: number }>('/auth/sessions')
};
