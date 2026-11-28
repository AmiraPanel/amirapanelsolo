import { api } from './client';

/**
 * Security Checkup (backend: services::security_checkup, same API as Amira
 * Pro). A run checks the Amira-specific things, stores one result per check
 * and a score; the panel runs it daily, the admin can run it now, accept a
 * finding as a known risk, or apply a safe fix.
 */

export type CheckupSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type CheckupStatus = 'pass' | 'fail' | 'warn' | 'error' | 'skipped';

export interface CheckupCounts {
	critical: number;
	high: number;
	medium: number;
	low: number;
	info: number;
	passed: number;
	accepted: number;
	errors: number;
	skipped: number;
	new: number;
}

export interface CheckupRun {
	id: number;
	trigger: 'scheduled' | 'manual' | 'mcp';
	owner: 'api' | 'daemon';
	initiated_by: string | null;
	status: 'running' | 'completed' | 'failed';
	score: number | null;
	grade: string | null;
	counts: Partial<CheckupCounts>;
	checks_total: number;
	checks_done: number;
	current_check: string | null;
	error: string | null;
	started_at: string;
	completed_at: string | null;
}

export interface CheckupFix {
	id: string;
	label: string;
	description: string;
	available: boolean;
	blocked_reason: string | null;
}

export interface CheckupAcceptance {
	check_id: string;
	reason: string;
	accepted_by: string | null;
	accepted_by_email: string | null;
	accepted_at: string;
	expires_at: string | null;
}

export interface CheckupResult {
	run_id: number;
	check_id: string;
	category: string;
	title: string;
	severity: CheckupSeverity;
	status: CheckupStatus;
	finding: string;
	why: string;
	recommendation: string;
	details: Record<string, unknown> & { items?: string[] };
	fix: CheckupFix | null;
	fingerprint: string;
	is_new: boolean;
	accepted: boolean;
	duration_ms: number;
	checked_at: string;
	acceptance: CheckupAcceptance | null;
	acceptance_active: boolean;
}

export interface CheckupSchedule {
	enabled: boolean;
	time: string;
	timezone: string;
	next_run_at: string | null;
	last_scheduled_at: string | null;
}

export interface CheckupCatalogEntry {
	id: string;
	category: string;
	title: string;
	severity: CheckupSeverity;
}

export interface CheckupOverview {
	latest: CheckupRun | null;
	running: CheckupRun | null;
	last_failed: CheckupRun | null;
	results: CheckupResult[];
	acceptances: CheckupAcceptance[];
	schedule: CheckupSchedule;
	checks_total: number;
	catalog: CheckupCatalogEntry[];
}

export interface CheckupFixReport {
	fix_id: string;
	message: string;
	result: CheckupResult;
	resolved: boolean;
}

export const checkupApi = {
	overview: () => api.get<CheckupOverview>('/admin/security/checkup'),
	run: () => api.post<CheckupRun>('/admin/security/checkup/run', {}),
	getRun: (id: number) =>
		api.get<{ run: CheckupRun; results: CheckupResult[] }>(`/admin/security/checkup/runs/${id}`),
	history: (limit = 30) => api.get<CheckupRun[]>(`/admin/security/checkup/history?limit=${limit}`),
	recheck: (checkId: string) =>
		api.post<CheckupResult>('/admin/security/checkup/recheck', { check_id: checkId }),
	fixPreview: (checkId: string) =>
		api.get<CheckupFix>(`/admin/security/checkup/fix/${encodeURIComponent(checkId)}`),
	fix: (checkId: string) =>
		api.post<CheckupFixReport>('/admin/security/checkup/fix', { check_id: checkId }),
	accept: (checkId: string, reason: string, expiresAt: string | null) =>
		api.post<CheckupAcceptance>('/admin/security/checkup/accept', {
			check_id: checkId,
			reason,
			expires_at: expiresAt
		}),
	unaccept: (checkId: string) =>
		api.del<void>(`/admin/security/checkup/accept/${encodeURIComponent(checkId)}`),
	schedule: () => api.get<CheckupSchedule>('/admin/security/checkup/schedule'),
	saveSchedule: (body: { enabled?: boolean; time?: string }) =>
		api.put<CheckupSchedule>('/admin/security/checkup/schedule', body)
};

export const SEVERITY_ORDER: CheckupSeverity[] = ['critical', 'high', 'medium', 'low', 'info'];

export const CATEGORY_LABELS: Record<string, string> = {
	panel: 'Panel',
	system: 'System & SSH',
	network: 'Network & firewall',
	protection: 'Protection',
	mail: 'Mail',
	hosting: 'Hosting',
	web: 'Web server'
};

export const SEVERITY_LABELS: Record<CheckupSeverity, string> = {
	critical: 'Critical',
	high: 'High',
	medium: 'Medium',
	low: 'Low',
	info: 'Info'
};

/** Badge colours, matching the security dashboard's severity badges. */
export function severityClass(severity: string): string {
	switch (severity) {
		case 'critical':
			return 'bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/20';
		case 'high':
			return 'bg-orange-500/15 text-orange-700 dark:text-orange-400 border-orange-500/20';
		case 'medium':
			return 'bg-yellow-500/15 text-yellow-700 dark:text-yellow-400 border-yellow-500/20';
		case 'low':
			return 'bg-blue-500/15 text-blue-700 dark:text-blue-400 border-blue-500/20';
		default:
			return 'bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/20';
	}
}

/** Text colour of a score. */
export function scoreClass(score: number | null | undefined): string {
	if (score === null || score === undefined) return 'text-muted-foreground';
	if (score >= 90) return 'text-emerald-500';
	if (score >= 70) return 'text-yellow-500';
	return 'text-red-500';
}

/** A finding the admin should act on (failed or warned, not accepted). */
export function isOpenFinding(r: CheckupResult): boolean {
	return (r.status === 'fail' || r.status === 'warn') && !r.acceptance_active;
}
