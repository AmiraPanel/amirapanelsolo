/**
 * Security scans as background jobs, and the Firewall Logs filters.
 *
 * Starting a ClamAV, Lynis or rootkit scan answers at once with a `running`
 * record (a scan can take longer than nginx keeps a request open). Poll it
 * with `pollJob` until it is `completed` or `failed`.
 */
import { api } from './client';
import type {
	FirewallLogResponse,
	FirewallLogStats,
	LynisAudit,
	RootkitScan,
	VirusScan
} from '$lib/types';

/**
 * Poll `fetchJob` every `intervalMs` (default 3 s) until the job is no longer
 * `running`. Returns the finished job, or `null` when `signal` aborted (the
 * page was left). A transient error (panel restart, network) keeps polling.
 */
export async function pollJob<T extends { status: string }>(
	fetchJob: () => Promise<T>,
	opts: { signal?: AbortSignal; intervalMs?: number; onUpdate?: (job: T) => void } = {}
): Promise<T | null> {
	const every = opts.intervalMs ?? 3000;
	for (;;) {
		if (opts.signal?.aborted) return null;
		await new Promise((r) => setTimeout(r, every));
		if (opts.signal?.aborted) return null;
		let job: T;
		try {
			job = await fetchJob();
		} catch {
			continue;
		}
		opts.onUpdate?.(job);
		if (job.status !== 'running') return job;
	}
}

/** `GET /firewall/logs/stats`, with whether the UFW log can be read. */
export interface FirewallLogStatsDetail extends FirewallLogStats {
	/** ok | missing (UFW logging off) | unreadable (panel user not in group adm) */
	log_source: 'ok' | 'missing' | 'unreadable';
	last_parsed_at: string | null;
}

export interface FirewallLogFilters {
	page?: number;
	per_page?: number;
	/** BLOCK | ALLOW | LIMIT | AUDIT */
	action?: string;
	/** An address, or a prefix ending in `.`/`:` (e.g. `203.0.113.`). */
	src_ip?: string;
	dst_port?: number;
}

export const scanJobsApi = {
	/** Start a ClamAV scan (answers with the running scan). */
	startVirusScan: (path: string, quarantine = false) =>
		api.post<VirusScan>('/admin/security/scan', { path, quarantine }),
	getScan: (id: number) => api.get<VirusScan>(`/admin/security/scan/${id}`),

	/** Start a Lynis audit (or join the one already running). */
	startLynis: () => api.post<LynisAudit>('/admin/security/lynis/run', {}),
	getLynis: (id: number) => api.get<LynisAudit>(`/admin/security/lynis/${id}`),

	/** Start an rkhunter/chkrootkit scan (or join the one already running). */
	startRootkit: (scanner: string) =>
		api.post<RootkitScan>('/admin/security/rootkit/scan', { scanner }),
	getRootkit: (id: number) => api.get<RootkitScan>(`/admin/security/rootkit/${id}`),

	firewallLogs: (params: FirewallLogFilters = {}) => {
		const sp = new URLSearchParams();
		if (params.page) sp.set('page', String(params.page));
		if (params.per_page) sp.set('per_page', String(params.per_page));
		if (params.action) sp.set('action', params.action);
		if (params.src_ip) sp.set('src_ip', params.src_ip);
		if (params.dst_port) sp.set('dst_port', String(params.dst_port));
		const qs = sp.toString();
		return api.get<FirewallLogResponse>(`/admin/firewall/logs${qs ? `?${qs}` : ''}`);
	},
	firewallLogStats: () => api.get<FirewallLogStatsDetail>('/admin/firewall/logs/stats')
};
