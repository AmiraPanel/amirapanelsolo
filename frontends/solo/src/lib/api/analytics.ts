import { api } from './client';

// ---------------------------------------------------------------------------
// Built-in website analytics
// ---------------------------------------------------------------------------

export type AnalyticsRange = '24h' | '7d' | '30d' | '90d';

/** A preset range or chosen days (YYYY-MM-DD, UTC days, inclusive). */
export type AnalyticsPeriod =
	| { range: AnalyticsRange }
	| { range: 'custom'; from: string; to: string };

/** The query string of a period: `range=7d` or `range=custom&from=…&to=…`. */
export function periodQuery(p: AnalyticsPeriod): string {
	if (p.range === 'custom') {
		return `range=custom&from=${encodeURIComponent(p.from)}&to=${encodeURIComponent(p.to)}`;
	}
	return `range=${p.range}`;
}

/** Read a period back from URL parameters (report page). */
export function periodFromParams(params: URLSearchParams): AnalyticsPeriod {
	const from = params.get('from');
	const to = params.get('to');
	if (from && to) return { range: 'custom', from, to };
	const r = params.get('range');
	return { range: r === '24h' || r === '30d' || r === '90d' ? r : '7d' };
}

/** Download a CSV export (authenticated) under the server's file name. */
export async function downloadCsv(path: string, fallbackName: string): Promise<void> {
	const resp = await api.fetchAuthenticated('GET', path);
	if (!resp.ok) {
		const err = await resp.json().catch(() => ({ error: 'Could not export' }));
		throw new Error(err.error ?? 'Could not export');
	}
	const disposition = resp.headers.get('content-disposition') ?? '';
	const name = /filename="([^"]+)"/.exec(disposition)?.[1] ?? fallbackName;
	const url = URL.createObjectURL(await resp.blob());
	const a = document.createElement('a');
	a.href = url;
	a.download = name;
	document.body.appendChild(a);
	a.click();
	a.remove();
	setTimeout(() => URL.revokeObjectURL(url), 30000);
}

export interface KeyCount {
	key: string;
	count: number;
}

export interface AnalyticsSummary {
	/** 24h: distinct visitors; longer ranges: unique visitors per day, added up. */
	visitors: number;
	pageviews: number;
	requests: number;
	bot_requests: number;
	bandwidth_bytes: number;
	avg_response_ms: number | null;
	p95_response_ms: number | null;
	/** Share of requests answered with a server error (5xx), 0..1. */
	error_rate: number;
}

export interface PreviousPeriod {
	/** null when the earlier period starts before visitor counting began. */
	visitors: number | null;
	pageviews: number | null;
	avg_response_ms: number | null;
	error_rate: number;
}

export interface SeriesPoint {
	t: string;
	/** null = no data (before visitor counting began). */
	visitors: number | null;
	pageviews: number | null;
	requests: number;
	bot_requests: number;
	errors: number;
	avg_response_ms: number | null;
}

export interface DomainAnalytics {
	domain_id: string;
	domain: string;
	range: AnalyticsRange | 'custom';
	summary: AnalyticsSummary;
	previous: PreviousPeriod;
	series: SeriesPoint[];
	top_pages: KeyCount[];
	/** Visits by external referrer host; "(direct)" = no referrer. */
	referrers: KeyCount[];
	browsers: KeyCount[];
	os: KeyCount[];
	devices: KeyCount[];
	/** Page views by country: ISO alpha-2 code, or "(unknown)". */
	countries: KeyCount[];
	status: { '2xx': number; '3xx': number; '4xx': number; '5xx': number };
	updated_at: string | null;
	/** First day (24h: first hour) with visitor counts; null = none yet. */
	visitors_since: string | null;
	/** First and last day of the period (UTC days). */
	from: string;
	to: string;
	granularity: 'hour' | 'day';
	/** How a custom range was adjusted to the data that is kept. */
	notes: string[];
}

export interface SiteOverview {
	domain_id: string;
	domain: string;
	visitors: number;
	pageviews: number;
	requests: number;
	bot_requests: number;
	bandwidth_bytes: number;
	change_pct: number | null;
	avg_response_ms: number | null;
	error_rate: number;
	bot_share: number;
}

export interface OverviewTotals {
	visitors: number;
	pageviews: number;
	requests: number;
	bot_requests: number;
	bandwidth_bytes: number;
	avg_response_ms: number | null;
	error_rate: number;
	bot_share: number;
	previous: PreviousPeriod;
	change_pct: number | null;
}

export interface AnalyticsOverview {
	range: AnalyticsRange | 'custom';
	/** First day with visitor counts on this server; null = none yet. */
	visitors_since: string | null;
	totals: OverviewTotals;
	sites: SiteOverview[];
	from: string;
	to: string;
	notes: string[];
}

export interface DomainDailyStats {
	stat_date: string;
	unique_visitors: number | null;
	pageviews: number | null;
	total_requests: number;
	bot_requests: number;
	total_bandwidth: number;
	requests_2xx: number;
	requests_3xx: number;
	requests_4xx: number;
	requests_5xx: number;
	avg_response_ms: number | null;
	p95_response_ms: number | null;
}

// ---------------------------------------------------------------------------
// Admin API
// ---------------------------------------------------------------------------

export const analyticsAdminApi = {
	getSitesOverview: (period: AnalyticsPeriod) =>
		api.get<AnalyticsOverview>(`/admin/analytics/overview?${periodQuery(period)}`),

	/** Every site's analytics as CSV. */
	exportSitesOverview: (period: AnalyticsPeriod) =>
		downloadCsv(`/admin/analytics/overview/export.csv?${periodQuery(period)}`, 'analytics-all-sites.csv')
};

// ---------------------------------------------------------------------------
// Domain API
// ---------------------------------------------------------------------------

export const analyticsDomainApi = {
	get: (domainId: string, period: AnalyticsPeriod) =>
		api.get<DomainAnalytics>(`/domains/${domainId}/analytics?${periodQuery(period)}`),

	/** The site's report as CSV (UTF-8 with BOM: Excel keeps Lao). */
	exportReport: (domainId: string, period: AnalyticsPeriod) =>
		downloadCsv(`/domains/${domainId}/analytics/export.csv?${periodQuery(period)}`, 'analytics.csv'),

	getDaily: (domainId: string, range?: string) =>
		api.get<DomainDailyStats[]>(
			`/domains/${domainId}/analytics/daily${range ? `?range=${range}` : ''}`
		),

	getReportUrl: (domainId: string) => `/api/v1/domains/${domainId}/analytics/report`
};

// ---------------------------------------------------------------------------
// Formatting helpers shared by the analytics views
// ---------------------------------------------------------------------------

export const RANGE_OPTIONS: { key: AnalyticsRange; label: string }[] = [
	{ key: '24h', label: '24 hours' },
	{ key: '7d', label: '7 days' },
	{ key: '30d', label: '30 days' },
	{ key: '90d', label: '90 days' }
];

/** Daily numbers are kept this many days, hour-by-hour numbers 14 days. */
export const DAILY_RETENTION_DAYS = 400;
export const HOURLY_RETENTION_DAYS = 14;

/** A UTC day (YYYY-MM-DD) `n` days before today. */
export function utcDay(daysAgo = 0): string {
	const now = new Date();
	return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - daysAgo))
		.toISOString()
		.slice(0, 10);
}

/** Days in an inclusive from–to range of UTC days. */
export function daysBetween(from: string, to: string): number {
	return Math.round((Date.parse(`${to}T00:00:00Z`) - Date.parse(`${from}T00:00:00Z`)) / 86400000) + 1;
}

/** "Oct 1 – Oct 7, 2026" (or one day: "Oct 7, 2026"). */
export function periodLabel(from: string, to: string): string {
	const opts = { month: 'short', day: 'numeric', timeZone: 'UTC' } as const;
	const year = { ...opts, year: 'numeric' } as const;
	const f = new Date(`${from}T00:00:00Z`);
	const t = new Date(`${to}T00:00:00Z`);
	if (from === to) return t.toLocaleDateString(undefined, year);
	const sameYear = f.getUTCFullYear() === t.getUTCFullYear();
	return `${f.toLocaleDateString(undefined, sameYear ? opts : year)} – ${t.toLocaleDateString(undefined, year)}`;
}

/** Notes about a chosen range that falls outside the data that is kept. */
export function retentionWarnings(from: string, to: string): string[] {
	const out: string[] = [];
	if (!from || !to) return out;
	if (from > to) return ['The start date is after the end date.'];
	if (from < utcDay(DAILY_RETENTION_DAYS - 1)) {
		out.push(`Daily numbers are kept for ${DAILY_RETENTION_DAYS} days: earlier days have no data.`);
	}
	if (to > utcDay(0)) out.push('Days after today have no data yet.');
	if (daysBetween(from, to) <= 2 && from < utcDay(HOURLY_RETENTION_DAYS - 1)) {
		out.push(
			`Hour-by-hour numbers are kept for ${HOURLY_RETENTION_DAYS} days: this range is shown by day.`
		);
	}
	return out;
}

let regionNames: Intl.DisplayNames | null = null;

/** "Laos" for "LA" (the browser's English region names); "Unknown" for "(unknown)". */
export function countryName(code: string): string {
	if (!/^[A-Z]{2}$/.test(code)) return 'Unknown';
	try {
		regionNames ??= new Intl.DisplayNames(['en'], { type: 'region' });
		return regionNames.of(code) ?? code;
	} catch {
		return code;
	}
}

/** The flag emoji of an alpha-2 country code ("" when not a code). */
export function flagEmoji(code: string): string {
	if (!/^[A-Za-z]{2}$/.test(code)) return '';
	return String.fromCodePoint(...[...code.toUpperCase()].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
}

/** A page path as people read it (percent-encoding undone when clean). */
export function readablePath(path: string): string {
	if (!path.includes('%')) return path;
	try {
		const decoded = decodeURIComponent(path);
		// eslint-disable-next-line no-control-regex
		return /[\u0000-\u001f\u007f]/.test(decoded) ? path : decoded;
	} catch {
		return path;
	}
}

/** Percent change, or null when there is nothing to compare with. */
export function pctChange(now: number, before: number): number | null {
	if (!before) return null;
	return Math.round(((now - before) / before) * 1000) / 10;
}

export function formatMs(ms: number | null | undefined): string {
	if (ms === null || ms === undefined) return '–';
	if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
	return `${Math.round(ms)} ms`;
}

export function formatPct(fraction: number, digits = 1): string {
	return `${(fraction * 100).toFixed(digits)}%`;
}

/** "Oct 16, 2026" for a YYYY-MM-DD day or an RFC 3339 time. */
export function formatDay(value: string): string {
	const d = new Date(value.length === 10 ? `${value}T00:00:00Z` : value);
	return d.toLocaleDateString(undefined, {
		month: 'short',
		day: 'numeric',
		year: 'numeric',
		timeZone: value.length === 10 ? 'UTC' : undefined
	});
}

/**
 * The note to show when a range reaches back before visitor counting began
 * (null when the whole range has visitor counts).
 */
export function visitorsSinceNote(since: string | null, rangeStart: string | undefined): string | null {
	if (!rangeStart) return null;
	if (!since) return 'Visitor counts start with the next visits after this update.';
	const startsBefore =
		since.length === 10 && rangeStart.length === 10
			? rangeStart < since
			: new Date(rangeStart).getTime() < new Date(since).getTime();
	if (!startsBefore) return null;
	if (since.length === 10) {
		return `Visitor counts start on ${formatDay(since)}. Earlier days show requests only.`;
	}
	const at = new Date(since).toLocaleString(undefined, {
		month: 'short',
		day: 'numeric',
		hour: '2-digit',
		minute: '2-digit'
	});
	return `Visitor counts start at ${at}. Earlier hours show requests only.`;
}
