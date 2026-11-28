import { api } from './client';
import type { TerminalSession } from '$lib/types';

/**
 * Where a code-server session is reached. On the MiraServe variant the
 * backend sends `proxy_path` (under the panel's own address); on Nginx the
 * editor has its own port (session port + 1000). ONE place for both pages
 * that open the editor (Terminal, Files).
 */
export function codeServerBaseUrl(session: TerminalSession, location: { origin: string; hostname: string }): string {
	if (session.proxy_path) return `${location.origin}${session.proxy_path}`;
	const host = session.proxy_host || session.code_server_domain || location.hostname;
	const externalPort = session.proxy_port ?? session.port + 1000;
	const scheme = session.proxy_ssl === false ? 'http' : 'https';
	return `${scheme}://${host}:${externalPort}`;
}

export const terminalApi = {
	listSessions: () => api.get<TerminalSession[]>('/terminal/sessions'),

	getSession: (sessionId: string) => api.get<TerminalSession>(`/terminal/sessions/${sessionId}`),

	createTerminal: () => api.post<TerminalSession>('/terminal/sessions'),

	createCodeServer: () => api.post<TerminalSession>('/terminal/codeserver'),

	/** Get or create a code-server session (reuses existing if active). */
	ensureCodeServer: () => api.post<TerminalSession>('/terminal/codeserver/ensure'),

	killSession: (sessionId: string) =>
		api.del<{ terminated: boolean }>(`/terminal/sessions/${sessionId}`),

	/** Admin-only: clean up expired sessions across all accounts. */
	cleanup: () => api.post<{ cleaned_up: number }>('/admin/terminal/cleanup')
};
