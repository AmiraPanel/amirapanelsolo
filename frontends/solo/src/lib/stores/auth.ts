import { writable } from 'svelte/store';
import { api } from '$lib/api/client';
import { goto } from '$app/navigation';

export interface User {
	id: string;
	email: string;
	role: string;
	username: string;
	system_username: string | null;
	totp_enabled: boolean;
	/** Settings → Security requires 2FA and this account has none yet. */
	two_factor_setup_required?: boolean;
	created_at: string;
	// Solo: all features always enabled regardless of backend response
	allow_terminal: true;
	allow_codeserver: true;
	allow_docker: true;
	allow_email_marketing: true;
}

interface AuthState {
	user: User | null;
	isAuthenticated: boolean;
	loading: boolean;
}

/** Normalize API response to Solo defaults: admin role, all features on. */
function asSoloUser(raw: Record<string, unknown>): User {
	return {
		...(raw as unknown as User),
		role: 'admin',
		allow_terminal: true,
		allow_codeserver: true,
		allow_docker: true,
		allow_email_marketing: true
	};
}

function createAuthStore() {
	const { subscribe, set, update } = writable<AuthState>({
		user: null,
		isAuthenticated: false,
		loading: true
	});

	return {
		subscribe,
		login: async (login: string, password: string, totp_code?: string) => {
			const response = await api.post<{
				access_token?: string;
				requires_totp: boolean;
			}>('/auth/login', { login, password, totp_code });

			if (response.requires_totp && !totp_code) {
				return { requires_totp: true };
			}

			if (response.access_token) {
				api.setAccessToken(response.access_token);
				// Fetch user profile after successful login
				try {
					const raw = await api.get<Record<string, unknown>>('/auth/me');
					set({ user: asSoloUser(raw), isAuthenticated: true, loading: false });
				} catch {
					// Token works but /me failed - set authenticated without user details
					set({ user: null, isAuthenticated: true, loading: false });
				}
			}
			return { requires_totp: false };
		},
		/** Sign in with a passkey held by this device (no password, no code). */
		loginWithPasskey: async () => {
			const { passkeySignIn } = await import('$lib/passkeys');
			api.setAccessToken(await passkeySignIn());
			try {
				const user = await api.get<User>('/auth/me');
				set({ user, isAuthenticated: true, loading: false });
			} catch {
				set({ user: null, isAuthenticated: true, loading: false });
			}
		},
		logout: async () => {
			try {
				await api.logout();
			} catch {
				/* ignore - session may already be invalid */
			}
			set({ user: null, isAuthenticated: false, loading: false });
			goto('/login');
		},
		checkAuth: async () => {
			if (!(await api.restoreSession())) {
				set({ user: null, isAuthenticated: false, loading: false });
				return false;
			}
			try {
				const raw = await api.get<Record<string, unknown>>('/auth/me');
				set({ user: asSoloUser(raw), isAuthenticated: true, loading: false });
				return true;
			} catch {
				api.clearTokens();
				set({ user: null, isAuthenticated: false, loading: false });
				return false;
			}
		},
		setLoading: (loading: boolean) => update((s) => ({ ...s, loading }))
	};
}

export const auth = createAuthStore();
