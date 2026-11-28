import type { WorkloadKind, WorkloadRange } from '$lib/api/monitoring';

/** Display order, label and chart colour of every workload kind. */
export const KIND_META: Record<WorkloadKind, { label: string; color: string }> = {
	docker: { label: 'Docker', color: '#1565c0' },
	php: { label: 'PHP', color: '#8b5cf6' },
	node: { label: 'Node.js', color: '#22c55e' },
	python: { label: 'Python', color: '#eab308' },
	account_other: { label: 'Other apps & processes', color: '#a3a3a3' },
	database: { label: 'Databases', color: '#f97316' },
	web: { label: 'Web server', color: '#06b6d4' },
	mail: { label: 'Mail', color: '#ec4899' },
	panel: { label: 'Panel', color: '#14b8a6' },
	system: { label: 'System', color: '#64748b' }
};

export const KIND_ORDER = Object.keys(KIND_META) as WorkloadKind[];

export function kindLabel(kind: string): string {
	return KIND_META[kind as WorkloadKind]?.label ?? kind;
}

export function kindColor(kind: string): string {
	return KIND_META[kind as WorkloadKind]?.color ?? '#64748b';
}

/** Hex colour with alpha (for area fills). */
export function withAlpha(hex: string, alpha: number): string {
	const h = hex.replace('#', '');
	const n = parseInt(h, 16);
	return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${alpha})`;
}

/** "% of one core" → readable text: 250 → "2.5 cores", 12.3 → "12%". */
export function formatCpu(pct: number | null | undefined): string {
	if (pct == null) return '—';
	if (pct >= 100) return `${(pct / 100).toFixed(pct >= 1000 ? 0 : 1)} cores`;
	if (pct >= 10) return `${pct.toFixed(0)}%`;
	if (pct >= 0.1) return `${pct.toFixed(1)}%`;
	return pct > 0 ? '<0.1%' : '0%';
}

export function formatBytesShort(bytes: number | null | undefined): string {
	if (bytes == null) return '—';
	if (bytes <= 0) return '0 B';
	const units = ['B', 'KB', 'MB', 'GB', 'TB'];
	const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
	const v = bytes / Math.pow(1024, i);
	return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}

export function formatRate(bps: number | null | undefined): string {
	if (bps == null) return '—';
	return `${formatBytesShort(bps)}/s`;
}

/** Axis / tooltip label of a bucket start (Unix seconds). */
export function bucketLabel(t: number, range: WorkloadRange): string {
	const d = new Date(t * 1000);
	if (range === '1h' || range === '24h') {
		return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
	}
	return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

/**
 * What a workload serves, for tables. Solo has one owner, so the site (when
 * known) says more than the account: "example.com", "Your sites" (the
 * owner's processes without a site) or "Server" (shared services).
 */
export function workloadOwner(w: { account: string | null; account_id: string | null; domain: string | null }): string {
	if (w.domain) return w.domain;
	return w.account_id ? 'Your sites' : 'Server';
}
