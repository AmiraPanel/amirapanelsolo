import { botCheckHeaders } from '$lib/bot-check';
import { goto } from '$app/navigation';

const API_BASE = '/api/v1';

interface ApiError {
	error: string;
	code?: string;
}

/** 403 code: Settings → Security requires 2FA and this account has none. */
export const TWO_FACTOR_REQUIRED_CODE = '2fa_setup_required';
/** 401 code: the session sat idle longer than the idle timeout. */
export const IDLE_TIMEOUT_CODE = 'session_idle_timeout';

/** The current in-app location, for `?redirect=`. */
function currentLocation(): string {
	return window.location.pathname + window.location.search;
}

/** An API error with its HTTP status (and the server's `code`, when sent). */
export class ApiRequestError extends Error {
	constructor(
		message: string,
		readonly status: number,
		readonly code?: string
	) {
		super(message);
	}
}

class ApiClient {
	private accessToken: string | null = null;
	private refreshPromise: Promise<boolean> | null = null;
	/** Why the session ended, when the server said (idle timeout); read by the login redirect. */
	signedOutReason: 'idle' | null = null;

	constructor() {
		// Credentials written by older bundles are deliberately discarded. The
		// rotating refresh session now lives in an HttpOnly cookie and the access
		// token remains in memory only.
		if (typeof window !== 'undefined') {
			localStorage.removeItem('access_token');
			localStorage.removeItem('refresh_token');
		}
	}

	setAccessToken(access: string) {
		this.noSessionUntil = 0;
		this.signedOutReason = null;
		this.accessToken = access;
	}

	/** The `code` of an error response, without consuming its body. */
	private async errorCode(response: Response): Promise<string | undefined> {
		if (response.ok) return undefined;
		try {
			const body = await response.clone().json();
			return typeof body?.code === 'string' ? body.code : undefined;
		} catch {
			return undefined;
		}
	}

	/**
	 * Act on the sign-in policy codes (Settings → Security): an account that
	 * must set up 2FA goes to /2fa-setup (and back afterwards); an idle session
	 * goes to /login with the "signed out after inactivity" notice.
	 */
	private handlePolicyCode(code: string | undefined) {
		if (!code || typeof window === 'undefined') return;
		const here = window.location.pathname;
		if (code === TWO_FACTOR_REQUIRED_CODE) {
			if (here.startsWith('/2fa-setup') || here.startsWith('/login')) return;
			goto(`/2fa-setup?redirect=${encodeURIComponent(currentLocation())}`);
		} else if (code === IDLE_TIMEOUT_CODE) {
			this.signedOutReason = 'idle';
			this.clearTokens();
			if (here.startsWith('/login') || here.startsWith('/webmail')) return;
			goto(`/login?reason=idle&redirect=${encodeURIComponent(currentLocation())}`);
		}
	}

	/** Note the policy code of a response the caller handles itself. */
	private async inspect(response: Response): Promise<Response> {
		if (response.status === 401 || response.status === 403) {
			this.handlePolicyCode(await this.errorCode(response));
		}
		return response;
	}

	clearTokens() {
		this.accessToken = null;
	}

	get isAuthenticated(): boolean {
		return !!this.accessToken;
	}

	getAccessToken(): string | null {
		return this.accessToken;
	}

	private async request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
		const headers: Record<string, string> = {
			'Content-Type': 'application/json'
		};
		if (this.accessToken) {
			headers['Authorization'] = `Bearer ${this.accessToken}`;
		}
		if (path === '/auth/login') Object.assign(headers, botCheckHeaders());

		let response = await fetch(`${API_BASE}${path}`, {
			method,
			headers,
			body: body !== undefined ? JSON.stringify(body) : undefined,
			credentials: 'same-origin',
			signal
		});

		// Try refresh if 401
		if (response.status === 401 && !['/auth/login', '/auth/refresh', '/auth/logout'].includes(path)) {
			const refreshed = await this.tryRefresh();
			if (refreshed) {
				if (this.accessToken) headers['Authorization'] = `Bearer ${this.accessToken}`;
				response = await fetch(`${API_BASE}${path}`, {
					method,
					headers,
					body: body !== undefined ? JSON.stringify(body) : undefined,
					credentials: 'same-origin',
					signal
				});
			}
		}

		if (!response.ok) {
			const err: ApiError = await response.json().catch(() => ({ error: 'Unknown error' }));
			this.handlePolicyCode(err.code);
			// A change refused because a web server switch runs: every page
			// shows the switch notice (the caller still gets the error).
			if (response.status === 423 && typeof window !== 'undefined') {
				window.dispatchEvent(new CustomEvent('amira:switch-running'));
			}
			throw new ApiRequestError(err.error, response.status, err.code);
		}

		if (response.status === 204) return undefined as T;
		return response.json();
	}

	private async tryRefresh(): Promise<boolean> {
		// Deduplicate concurrent refresh attempts — if a refresh is already
		// in-flight, all callers share the same promise.
		if (this.refreshPromise) {
			return this.refreshPromise;
		}

		this.refreshPromise = this.doRefresh();
		try {
			return await this.refreshPromise;
		} finally {
			this.refreshPromise = null;
		}
	}

	/** Timestamp until which we know there is no session (last refresh was 401). */
	private noSessionUntil = 0;

	private async doRefresh(): Promise<boolean> {
		// A cold tab asks for a refresh from several places at once (layout,
		// page, route guard). Once the server has said "no session", don't ask
		// again for a few seconds — every extra call is wasted and counts
		// against the API rate limit.
		if (Date.now() < this.noSessionUntil) {
			this.clearTokens();
			return false;
		}
		try {
			const response = await fetch(`${API_BASE}/auth/refresh`, {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				credentials: 'same-origin'
			});
			if (!response.ok) {
				if (response.status === 401) {
					// No valid session: nothing to expire server-side. Calling
					// /logout here only generated an extra request per page load.
					this.noSessionUntil = Date.now() + 5000;
					if ((await this.errorCode(response)) === IDLE_TIMEOUT_CODE) this.signedOutReason = 'idle';
				} else if (response.status === 403) {
					// Session rejected (rotation reuse etc.): clear the cookie.
					await this.expireSessionCookie();
				}
				this.clearTokens();
				return false;
			}
			const data = await response.json();
			if (typeof data.access_token !== 'string' || !data.access_token) {
				this.clearTokens();
				return false;
			}
			this.setAccessToken(data.access_token);
			return true;
		} catch {
			this.clearTokens();
			return false;
		}
	}

	private async expireSessionCookie(): Promise<void> {
		try {
			await fetch(`${API_BASE}/auth/logout`, {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				credentials: 'same-origin'
			});
		} catch {
			// The cookie will expire naturally if the server is unreachable.
		}
	}

	async restoreSession(): Promise<boolean> {
		if (this.accessToken) return true;
		return this.tryRefresh();
	}

	async logout(): Promise<void> {
		try {
			await fetch(`${API_BASE}/auth/logout`, {
				method: 'POST',
				headers: { 'Content-Type': 'application/json' },
				credentials: 'same-origin'
			});
		} finally {
			this.clearTokens();
		}
	}

	get = <T>(path: string) => this.request<T>('GET', path);
	/** `signal` stops the request (a dialog closed while it was on its way). */
	post = <T>(path: string, body?: unknown, opts: { signal?: AbortSignal } = {}) => this.request<T>('POST', path, body, opts.signal);
	put = <T>(path: string, body?: unknown) => this.request<T>('PUT', path, body);
	del = <T>(path: string, body?: unknown) => this.request<T>('DELETE', path, body);

	postFormData = async <T>(path: string, formData: FormData): Promise<T> => {
		const headers: Record<string, string> = {};
		if (this.accessToken) {
			headers['Authorization'] = `Bearer ${this.accessToken}`;
		}
		// Don't set Content-Type; let browser set it with boundary
		let response = await fetch(`${API_BASE}${path}`, {
			method: 'POST',
			headers,
			body: formData,
			credentials: 'same-origin'
		});

		// Try refresh if 401
		if (response.status === 401) {
			const refreshed = await this.tryRefresh();
			if (refreshed) {
				if (this.accessToken) headers['Authorization'] = `Bearer ${this.accessToken}`;
				response = await fetch(`${API_BASE}${path}`, {
					method: 'POST',
					headers,
					body: formData,
					credentials: 'same-origin'
				});
			}
		}

		if (!response.ok) {
			const err = await response.json().catch(() => ({ error: 'Unknown error' }));
			this.handlePolicyCode(err.code);
			throw new ApiRequestError(err.error, response.status, err.code);
		}
		if (response.status === 204) return undefined as T;
		return response.json();
	};

	fetchAuthenticatedWithBody = async (
		method: string,
		path: string,
		body: unknown
	): Promise<Response> => {
		const headers: Record<string, string> = {
			'Content-Type': 'application/json'
		};
		if (this.accessToken) {
			headers['Authorization'] = `Bearer ${this.accessToken}`;
		}

		let response = await fetch(`${API_BASE}${path}`, {
			method,
			headers,
			body: JSON.stringify(body),
			credentials: 'same-origin'
		});

		if (response.status === 401) {
			const refreshed = await this.tryRefresh();
			if (refreshed) {
				if (this.accessToken) headers['Authorization'] = `Bearer ${this.accessToken}`;
				response = await fetch(`${API_BASE}${path}`, {
					method,
					headers,
					body: JSON.stringify(body),
					credentials: 'same-origin'
				});
			}
		}

		return this.inspect(response);
	};

	fetchAuthenticated = async (method: string, path: string): Promise<Response> => {
		const headers: Record<string, string> = {};
		if (this.accessToken) {
			headers['Authorization'] = `Bearer ${this.accessToken}`;
		}

		let response = await fetch(`${API_BASE}${path}`, {
			method,
			headers,
			credentials: 'same-origin'
		});

		// Try refresh if 401
		if (response.status === 401) {
			const refreshed = await this.tryRefresh();
			if (refreshed) {
				if (this.accessToken) headers['Authorization'] = `Bearer ${this.accessToken}`;
				response = await fetch(`${API_BASE}${path}`, {
					method,
					headers,
					credentials: 'same-origin'
				});
			}
		}

		return this.inspect(response);
	};
}

export const api = new ApiClient();
