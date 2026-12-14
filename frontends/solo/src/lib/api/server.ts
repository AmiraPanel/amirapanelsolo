import { api, ApiRequestError } from './client';

/** Server → Reboot (admin only). */

/** Something a reboot would interrupt (a backup, restore, transfer, upgrade…). */
export interface RunningJob {
	kind: string;
	name: string;
	since: string | null;
}

export type Repeat = 'once' | 'weekly';
export type Weekday = 'mon' | 'tue' | 'wed' | 'thu' | 'fri' | 'sat' | 'sun';

export interface NextReboot {
	at: string;
	/** Server time, e.g. "Sun 2026-11-01 03:00". */
	at_server_time: string;
	repeat: Repeat;
	/** Set while a due reboot waits for running jobs. */
	postponed_reason: string | null;
}

export interface RebootStatus {
	hostname: string;
	booted_at: string | null;
	uptime_seconds: number | null;
	running_kernel: string;
	newest_kernel: string | null;
	newer_kernel_installed: boolean;
	reboot_required: boolean;
	reboot_required_since: string | null;
	reboot_required_packages: string[];
	/** The next scheduled reboot, when the schedule is on. */
	scheduled: NextReboot | null;
	running_jobs: RunningJob[];
	server_time: string;
	server_timezone: string;
	delay_seconds: number;
}

export type RebootMode = 'graceful' | 'force';

export interface RebootResult {
	status: 'rebooting';
	mode: string;
	starts_in_seconds: number;
	hostname: string;
}

export interface BackupWindow {
	name: string;
	frequency: 'hourly' | 'daily' | 'weekly' | 'monthly';
	next_start: string;
	next_start_server_time: string;
	/** "at 02:00", "on Sundays at 02:00", … */
	starts: string;
	expected_minutes: number;
	from_history: boolean;
	/** Keep the reboot out of avoid_from .. avoid_to (HH:MM, server time). */
	avoid_from: string;
	avoid_to: string;
	always_busy: boolean;
	/** false for hourly backups: the reboot waits for them instead. */
	checked_on_save: boolean;
}

export interface LastRun {
	result: 'ran' | 'skipped' | 'failed';
	reason: string | null;
	slot: string | null;
	slot_server_time: string | null;
	at: string | null;
}

export interface RebootSchedule {
	enabled: boolean;
	/** HH:MM, server time. */
	time: string;
	repeat: Repeat;
	weekday: Weekday | null;
	next: NextReboot | null;
	last_run: LastRun | null;
	backup_windows: BackupWindow[];
	server_timezone: string;
	margin_minutes: number;
	postpone_max_minutes: number;
}

export interface RebootScheduleRequest {
	enabled: boolean;
	time: string;
	repeat: Repeat;
	weekday?: Weekday | null;
}

export const serverApi = {
	rebootStatus: () => api.get<RebootStatus>('/admin/server/reboot'),
	reboot: (mode: RebootMode, confirmHostname: string, ignoreRunning = false) =>
		api.post<RebootResult>('/admin/server/reboot', {
			mode,
			confirm_hostname: confirmHostname,
			ignore_running: ignoreRunning
		}),
	rebootSchedule: () => api.get<RebootSchedule>('/admin/server/reboot/schedule'),
	saveRebootSchedule: (req: RebootScheduleRequest) =>
		api.put<RebootSchedule>('/admin/server/reboot/schedule', req)
};

/** The reboot was refused because jobs are running (409 jobs_running). */
export function isJobsRunning(err: unknown): boolean {
	return err instanceof ApiRequestError && err.status === 409 && err.code === 'jobs_running';
}

/** Whether the panel answers (no login needed); false while the server is down. */
export async function panelAnswers(timeoutMs = 4000): Promise<boolean> {
	const ctl = new AbortController();
	const t = setTimeout(() => ctl.abort(), timeoutMs);
	try {
		const res = await fetch('/api/v1/health', { cache: 'no-store', signal: ctl.signal });
		return res.ok;
	} catch {
		return false;
	} finally {
		clearTimeout(t);
	}
}

// ── Server → OS Updates (admin only) ────────────────────────────────

export type UpdateClass = 'automatic' | 'window' | 'ask_first';
export type RebootPolicy = 'critical_kernel' | 'never';
export type DigestFrequency = 'daily' | 'weekly' | 'off';

export interface OsUpdateSettings {
	/** HH:MM, server time. */
	window_start: string;
	/** 30..480 */
	window_minutes: number;
	automatic_enabled: boolean;
	window_enabled: boolean;
	ask_first_notify: boolean;
	reboot_policy: RebootPolicy;
	digest: DigestFrequency;
}

/** One pending package and why it is in its class. */
export interface ClassifiedUpdate {
	name: string;
	installed: string | null;
	candidate: string;
	class: UpdateClass;
	family: string;
	reason: string;
	new_dependency: boolean;
	needs_reboot: boolean;
	security: boolean;
	origin: string;
}

export type OsUpdateTrigger = 'automatic' | 'window' | 'manual';
export type OsUpdateRunStatus = 'running' | 'applied' | 'failed' | 'rolled_back' | 'rollback_failed' | 'skipped';

export interface OsUpdateRun {
	id: number;
	started_at: string;
	finished_at: string | null;
	trigger: OsUpdateTrigger;
	update_class: 'automatic' | 'window';
	status: OsUpdateRunStatus;
	packages: { name: string; from: string | null; to: string }[];
	regressions: { kind: string; detail: string }[];
	rollback: string | null;
	error: string | null;
	reboot_required: boolean;
	summary: string | null;
}

/** What the panel checked before and after a run. */
export interface OsUpdateSnapshot {
	/** code 0 = no answer */
	sites: { domain: string; code: number }[];
	containers_running: number | null;
	failed_units: string[];
	panel_ok: boolean;
	mail_ports: { port: number; open: boolean }[];
}

export interface OsUpdateStatus {
	settings: OsUpdateSettings;
	/** "YYYY-MM-DD HH:MM", server time. */
	server_time: string;
	timezone: string;
	last_check_at: string | null;
	last_check_error: string | null;
	pending: {
		automatic: ClassifiedUpdate[];
		window: ClassifiedUpdate[];
		ask_first: ClassifiedUpdate[];
		new_dependencies: string[];
		held_back: string[];
		removals_skipped: string[];
	};
	kernel: { running: string | null; newest_installed: string | null };
	reboot_pending: boolean;
	reboot_reason: string | null;
	reboot_pending_since: string | null;
	/** The current or next window ("YYYY-MM-DD HH:MM", server time). */
	window: { open: boolean; start: string; end: string; done_for_this_window: boolean };
	running: { id: number; started_at: string; class: string } | null;
	/** What a window run would wait for: backups, Docker builds… */
	busy: RunningJob[];
	last_applied: OsUpdateRun | null;
	last_auto_run_at: string | null;
	last_digest_at: string | null;
}

export interface OsUpdateRunDetail {
	run: OsUpdateRun;
	before_check: OsUpdateSnapshot | null;
	after_check: OsUpdateSnapshot | null;
	output: string | null;
}

export const osUpdatesApi = {
	status: () => api.get<OsUpdateStatus>('/admin/server/updates'),
	settings: () => api.get<OsUpdateSettings>('/admin/server/updates/settings'),
	saveSettings: (patch: Partial<OsUpdateSettings>) =>
		api.put<OsUpdateSettings>('/admin/server/updates/settings', patch),
	/** apt-get update + a simulation; can take a few minutes. */
	check: () => api.post<OsUpdateStatus>('/admin/server/updates/check'),
	/** Starts a run in the background (409 when one is already running). */
	apply: (includeWindow: boolean) =>
		api.post<{ started: boolean; include_window: boolean }>('/admin/server/updates/apply', {
			include_window: includeWindow
		}),
	runs: (limit = 50) => api.get<{ runs: OsUpdateRun[] }>(`/admin/server/updates/runs?limit=${limit}`),
	run: (id: number) => api.get<OsUpdateRunDetail>(`/admin/server/updates/runs/${id}`)
};

// ── Server → Web Server (admin only) ────────────────────────────────

export type WebServerName = 'nginx' | 'miraserve';
export type SwitchJobState = 'running' | 'switched' | 'rolled_back' | 'needs_attention' | 'refused' | 'unknown';

/** The last switch, as the root job recorded it. */
export interface SwitchJob {
	target: WebServerName;
	from: WebServerName | null;
	state: SwitchJobState;
	exit_code: number | null;
	started_at: string | null;
	finished_at: string | null;
	/** The switch's last line: its summary or why it refused. */
	message: string | null;
}

/** Something the sites use that the other web server lacks. */
export interface SwitchPreCheckItem {
	key: string;
	title: string;
	/** Where it is used (a site and folder, a rule's name, …). */
	uses: string[];
	/** The switch refuses while this is set; otherwise it only stops working. */
	blocks: boolean;
}

export interface WebServerSwitchStatus {
	current: WebServerName;
	current_label: string;
	/** Installed versions (null: not installed or not readable). */
	current_version?: string | null;
	target_version?: string | null;
	target: WebServerName;
	target_label: string;
	running: boolean;
	upgrade_running: boolean;
	available: boolean;
	unavailable_reason: string | null;
	last_job: SwitchJob | null;
	/** The last job says "running" but nothing runs any more. */
	job_interrupted: boolean;
	log: string[];
	log_truncated: boolean;
	pre_check: SwitchPreCheckItem[];
	blocked: boolean;
	not_available: string[];
	what_happens: string;
}

export const webServerSwitchApi = {
	status: () => api.get<WebServerSwitchStatus>('/admin/server/web-server'),
	/** 202: the switch runs on by itself (the panel restarts during it). */
	start: (target: WebServerName) =>
		api.post<{ status: 'started'; from: WebServerName; to: WebServerName }>('/admin/server/web-server/switch', {
			target
		})
};

/** A switch is already running (409 from the job, 423 while the switch holds its lock). */
export function isSwitchRunning(err: unknown): boolean {
	return (
		err instanceof ApiRequestError &&
		((err.status === 423 && err.code === 'web_server_switch_running') ||
			(err.status === 409 && /switch is already running/i.test(err.message)))
	);
}
