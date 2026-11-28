import { api } from './client';

/** `GET/PUT/DELETE /domains/{id}/local-proxy` (admin). */
export interface LocalProxyStatus {
	domain: string;
	enabled: boolean;
	port: number | null;
	/** `http://127.0.0.1:<port>` when enabled. */
	target: string | null;
	/** Whether something listens on the port now (when enabled). */
	listening: boolean | null;
	web_server: string;
	/** Why turning it on would be refused (another app of the panel serves the domain). */
	blocked_by: string | null;
	warnings: string[];
	/** Nginx files of this site the panel did not write. */
	hand_written_files: string[];
	what_visitors_get: string;
	changed?: boolean;
}

export const localProxyApi = {
	get: (domainId: string) => api.get<LocalProxyStatus>(`/domains/${domainId}/local-proxy`),
	set: (domainId: string, port: number) =>
		api.put<LocalProxyStatus>(`/domains/${domainId}/local-proxy`, { port }),
	clear: (domainId: string) => api.del<LocalProxyStatus>(`/domains/${domainId}/local-proxy`)
};
