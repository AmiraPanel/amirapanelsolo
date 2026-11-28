import { api } from './client';
import type {
	ServerSnapshot,
	ServiceStatus,
	ProcessInfo,
	Alert
} from '$lib/types';

/** Workload kinds `workload_metrics.kind`, in chart stacking order. */
export type WorkloadKind =
	| 'docker'
	| 'php'
	| 'node'
	| 'python'
	| 'account_other'
	| 'database'
	| 'web'
	| 'mail'
	| 'panel'
	| 'system';

export type WorkloadRange = '1h' | '24h' | '7d' | '30d';

/** One timeline bucket; `cpu` is % of one core, `mem` bytes, per kind. */
export interface WorkloadTimelinePoint {
	t: number;
	has_data: boolean;
	cpu: Partial<Record<WorkloadKind, number>>;
	mem: Partial<Record<WorkloadKind, number>>;
}

export interface WorkloadKindTotal {
	kind: WorkloadKind;
	cpu_pct: number;
	mem_bytes: number;
}

export interface Workload {
	kind: WorkloadKind;
	account_id: string | null;
	account: string | null;
	name: string;
	domain: string | null;
	cpu_pct: number;
	mem_bytes: number;
	mem_limit_bytes: number | null;
	net_rx_bps: number | null;
	net_tx_bps: number | null;
	spark: number[] | null;
}

export interface ContainerUsage {
	id: string | null;
	account_id: string | null;
	account: string | null;
	name: string;
	source: 'app' | 'compose' | 'other';
	image: string | null;
	status: string | null;
	domain: string | null;
	cpu_limit_pct: number | null;
	memory_limit_mb: number | null;
	cpu_pct: number | null;
	mem_bytes: number | null;
	mem_limit_bytes: number | null;
	net_rx_bps: number | null;
	net_tx_bps: number | null;
	spark: number[] | null;
}

export interface WorkloadsOverview {
	range: WorkloadRange;
	resolution_secs: number;
	bucket_secs: number;
	spark_bucket_secs: number;
	cores: number;
	mem_total_bytes: number;
	sampled_at: string | null;
	kinds: WorkloadKind[];
	timeline: WorkloadTimelinePoint[];
	current: { by_kind: WorkloadKindTotal[]; workloads: Workload[] };
	containers: ContainerUsage[];
}

export interface WorkloadsSummary {
	cores: number;
	mem_total_bytes: number;
	sampled_at: string | null;
	by_kind: WorkloadKindTotal[];
	top: Workload[];
}

export interface WorkloadSeries {
	range: WorkloadRange;
	bucket_secs: number;
	kind: WorkloadKind;
	account_id: string | null;
	name: string;
	points: {
		t: number;
		cpu_pct: number;
		cpu_peak_pct: number;
		mem_bytes: number;
		mem_peak_bytes: number;
		net_rx_bps: number | null;
		net_tx_bps: number | null;
	}[];
}

export const monitoringApi = {
	snapshot: () => api.get<ServerSnapshot>('/admin/monitoring/snapshot'),

	history: (metricType: string, range: string) =>
		api.get<unknown[]>(
			`/admin/monitoring/history?metric_type=${encodeURIComponent(metricType)}&range=${encodeURIComponent(range)}`
		),

	services: () => api.get<ServiceStatus[]>('/admin/monitoring/services'),

	processes: () => api.get<ProcessInfo[]>('/admin/monitoring/processes'),

	workloads: (range: WorkloadRange) =>
		api.get<WorkloadsOverview>(`/admin/monitoring/workloads?range=${encodeURIComponent(range)}`),

	workloadsSummary: (top = 5) => api.get<WorkloadsSummary>(`/admin/monitoring/workloads/summary?top=${top}`),

	workloadSeries: (w: { kind: WorkloadKind; name: string; account_id: string | null }, range: WorkloadRange) => {
		const q = new URLSearchParams({ kind: w.kind, name: w.name, range });
		if (w.account_id) q.set('account_id', w.account_id);
		return api.get<WorkloadSeries>(`/admin/monitoring/workloads/series?${q.toString()}`);
	},

	alerts: (params?: { acknowledged?: boolean; limit?: number }) => {
		const searchParams = new URLSearchParams();
		if (params?.acknowledged !== undefined)
			searchParams.set('acknowledged', params.acknowledged.toString());
		if (params?.limit) searchParams.set('limit', params.limit.toString());
		const qs = searchParams.toString();
		return api.get<Alert[]>(`/admin/monitoring/alerts${qs ? `?${qs}` : ''}`);
	},

	alertsCount: () => api.get<{ count: number }>('/admin/monitoring/alerts/count'),

	manageService: (name: string, action: 'start' | 'stop' | 'restart') =>
		api.post<ServiceStatus>(`/admin/monitoring/services/${encodeURIComponent(name)}/${encodeURIComponent(action)}`),

	acknowledgeAlert: (id: number) =>
		api.post<{ acknowledged: boolean }>(`/admin/monitoring/alerts/${id}/acknowledge`),

	getWsUrl: () => {
		const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
		return `${protocol}//${window.location.host}/api/v1/admin/monitoring/ws`;
	},

	getWsToken: () => {
		return api.getAccessToken() ?? '';
	}
};
