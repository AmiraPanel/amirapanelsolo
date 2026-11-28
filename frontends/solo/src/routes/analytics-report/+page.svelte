<script lang="ts">
	// Print-ready website analytics report: "Download PDF" opens the
	// browser's print dialog (Save as PDF). No PDF library, nothing rendered
	// on the server; the panel's fonts (Phetsarath Lao for Lao) are used.
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { FileDown, Loader2, X } from '@lucide/svelte';
	import {
		analyticsAdminApi,
		analyticsDomainApi,
		countryName,
		daysBetween,
		formatMs,
		periodFromParams,
		periodLabel,
		readablePath,
		type AnalyticsOverview,
		type DomainAnalytics as DomainAnalyticsReport,
		type KeyCount
	} from '$lib/api/analytics';
	import { branding } from '$lib/stores/branding';
	import { formatBytes } from '$lib/utils/format';
	import CountryFlag from '$lib/components/analytics/country-flag.svelte';
	import PrintChart from '$lib/components/analytics/print-chart.svelte';

	function pctChange(cur: number, prev: number | null): number | null {
		if (prev === null || prev <= 0) return null;
		return ((cur - prev) / prev) * 100;
	}
	function formatChange(pct: number | null): string {
		if (pct === null) return 'new';
		const r = Math.round(pct);
		return r === 0 ? '0%' : `${r > 0 ? '+' : ''}${r}%`;
	}
	function formatShare(share: number): string {
		if (!share) return '0%';
		const pct = share * 100;
		if (pct < 0.1) return '<0.1%';
		return `${pct < 10 ? pct.toFixed(1) : Math.round(pct)}%`;
	}
	function formatRate(rate: number): string {
		if (!rate) return '0.00%';
		const pct = rate * 100;
		return pct < 0.01 ? '<0.01%' : `${pct.toFixed(2)}%`;
	}
	function previousLabel(range: string, from: string, to: string): string {
		if (range === '24h') return 'the 24 hours before';
		const n = daysBetween(from, to);
		return n === 1 ? 'the day before' : `the ${n} days before`;
	}
	const referrerLabel = (k: string) => (k === '(direct)' ? 'Direct / none' : k);
	const deviceLabel = (k: string) => k.charAt(0).toUpperCase() + k.slice(1);

	const params = page.url.searchParams;
	const period = periodFromParams(params);
	const domainId = params.get('domain');
	const scopeAll = params.get('scope') === 'all';

	let site = $state('');
	let report = $state<DomainAnalyticsReport | null>(null);
	let overview = $state<AnalyticsOverview | null>(null);
	let error = $state('');
	let fontsReady = $state(false);
	let chartReady = $state(false);
	const generated = new Date();

	const ready = $derived(
		fontsReady && ((!!report && (chartReady || report.series.length === 0)) || !!overview)
	);

	onMount(async () => {
		void branding.load();
		document.fonts.ready.then(() => (fontsReady = true));
		try {
			if (domainId) {
				report = await analyticsDomainApi.get(domainId, period);
				site = report.domain;
			} else if (scopeAll) {
				site = 'All sites';
				overview = await analyticsAdminApi.getSitesOverview(period);
			} else {
				error = 'Nothing to report: open this page from Analytics.';
			}
		} catch (err) {
			error = err instanceof Error ? err.message : 'Could not load the report';
		}
	});

	function print() {
		window.print();
	}

	const fmt = (n: number) => n.toLocaleString();
	const from = $derived(report?.from ?? overview?.from ?? '');
	const to = $derived(report?.to ?? overview?.to ?? '');
	const title = $derived(`${site} – website analytics, ${from && to ? periodLabel(from, to) : ''}`);

	function share(items: KeyCount[], kc: KeyCount): string {
		const total = items.reduce((s, i) => s + i.count, 0);
		return total ? formatShare(kc.count / total) : '';
	}
</script>

<svelte:head>
	<title>{title}</title>
</svelte:head>

<div class="report-page">
	<div class="toolbar no-print">
		<div>
			<p class="font-medium">Analytics report</p>
			<p class="text-sm opacity-70">
				"Download PDF" opens the print window: choose <b>Save as PDF</b> as the printer.
			</p>
		</div>
		<div class="flex gap-2">
			<button type="button" class="btn primary" onclick={print} disabled={!ready}>
				{#if ready}<FileDown class="h-4 w-4" />{:else}<Loader2 class="h-4 w-4 animate-spin" />{/if}
				Download PDF
			</button>
			<button type="button" class="btn" onclick={() => window.close()}>
				<X class="h-4 w-4" />
				Close
			</button>
		</div>
	</div>

	<article class="sheet">
		{#if error}
			<p class="text-red-700">{error}</p>
		{:else if !report && !overview}
			<p class="flex items-center gap-2 text-slate-500"><Loader2 class="h-4 w-4 animate-spin" /> Loading…</p>
		{:else}
			<header class="head">
				<div>
					<p class="eyebrow">Website analytics</p>
					<h1>{site}</h1>
					<p class="period">
						{periodLabel(from, to)} <span class="muted">· UTC days{report?.granularity === 'hour' ? ', by hour' : ''}</span>
					</p>
				</div>
				<div class="brand">
					{#if $branding.logo_url}<img src={$branding.logo_url} alt="" class="logo" />{/if}
					<p>{$branding.panel_name}</p>
					<p class="muted">Generated {generated.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}</p>
				</div>
			</header>

			{#each report?.notes ?? overview?.notes ?? [] as note (note)}
				<p class="note">{note}</p>
			{/each}

			{#if report}
				{@const s = report.summary}
				{@const p = report.previous}
				{@const prev = previousLabel(report.range, report.from, report.to)}
				{@const vc = pctChange(s.visitors, p.visitors)}
				{@const pc = pctChange(s.pageviews, p.pageviews)}
				<section class="kpis">
					<div class="kpi">
						<p class="label">Visitors</p>
						<p class="value">{fmt(s.visitors)}</p>
						<p class="sub">{vc === null ? 'nothing to compare' : `${formatChange(vc)} vs ${prev}`}</p>
					</div>
					<div class="kpi">
						<p class="label">Page views</p>
						<p class="value">{fmt(s.pageviews)}</p>
						<p class="sub">{pc === null ? 'nothing to compare' : `${formatChange(pc)} vs ${prev}`}</p>
					</div>
					<div class="kpi">
						<p class="label">Avg response</p>
						<p class="value">{formatMs(s.avg_response_ms)}</p>
						<p class="sub">95% within {formatMs(s.p95_response_ms)}</p>
					</div>
					<div class="kpi">
						<p class="label">Server errors</p>
						<p class="value">{formatRate(s.error_rate)}</p>
						<p class="sub">of {fmt(s.requests)} requests</p>
					</div>
					<div class="kpi">
						<p class="label">Requests</p>
						<p class="value">{fmt(s.requests)}</p>
						<p class="sub">bots {formatShare(s.requests ? s.bot_requests / s.requests : 0)}</p>
					</div>
					<div class="kpi">
						<p class="label">Data sent</p>
						<p class="value">{formatBytes(s.bandwidth_bytes)}</p>
						<p class="sub">bots included</p>
					</div>
				</section>
				<p class="muted small">
					{report.range === '24h'
						? 'Visitors: different people in the last 24 hours.'
						: 'Visitors: unique visitors per day, added up.'} Bots are not counted as visitors or page views.
				</p>

				<section class="block">
					<h2>Visitors and page views</h2>
					{#if fontsReady && report.series.length}
						<PrintChart series={report.series} onready={() => (chartReady = true)} />
					{/if}
				</section>

				{@const st = report.status}
				{@const stTotal = st['2xx'] + st['3xx'] + st['4xx'] + st['5xx']}
				{#if stTotal > 0}
					<section class="block">
						<h2>Answers</h2>
						<div class="statusbar">
							<span style="width:{(st['2xx'] / stTotal) * 100}%;background:#10b981"></span>
							<span style="width:{(st['3xx'] / stTotal) * 100}%;background:#3b82f6"></span>
							<span style="width:{(st['4xx'] / stTotal) * 100}%;background:#f59e0b"></span>
							<span style="width:{(st['5xx'] / stTotal) * 100}%;background:#ef4444"></span>
						</div>
						<p class="legend">
							<span><i style="background:#10b981"></i>OK {fmt(st['2xx'])}</span>
							<span><i style="background:#3b82f6"></i>Redirect {fmt(st['3xx'])}</span>
							<span><i style="background:#f59e0b"></i>Not found etc. {fmt(st['4xx'])}</span>
							<span><i style="background:#ef4444"></i>Server error {fmt(st['5xx'])}</span>
						</p>
					</section>
				{/if}

				<div class="grid2">
					{@render table('Top pages', 'Page views', report.top_pages.slice(0, 20), readablePath)}
					{@render table('Referrers', 'Visits', report.referrers, referrerLabel)}
				</div>
				<div class="grid2">
					{@render table('Countries', 'Page views', report.countries.slice(0, 15), countryName, true)}
					{@render table('Devices', 'Page views', report.devices, deviceLabel)}
				</div>
				<div class="grid2">
					{@render table('Browsers', 'Page views', report.browsers, (k) => k)}
					{@render table('Operating systems', 'Page views', report.os, (k) => k)}
				</div>
			{:else if overview}
				{@const t = overview.totals}
				{@const prev = previousLabel(overview.range, overview.from, overview.to)}
				{@const vChange = t.change_pct}
				{@const pvChange = pctChange(t.pageviews, t.previous.pageviews)}
				<section class="kpis">
					<div class="kpi">
						<p class="label">Visitors, all sites</p>
						<p class="value">{fmt(t.visitors)}</p>
						<p class="sub">
							{vChange === null ? 'nothing to compare' : `${formatChange(vChange)} vs ${prev}`}
						</p>
					</div>
					<div class="kpi">
						<p class="label">Page views</p>
						<p class="value">{fmt(t.pageviews)}</p>
						<p class="sub">
							{pvChange === null ? 'nothing to compare' : `${formatChange(pvChange)} vs ${prev}`}
						</p>
					</div>
					<div class="kpi">
						<p class="label">Avg response</p>
						<p class="value">{formatMs(t.avg_response_ms)}</p>
						<p class="sub">{fmt(t.requests)} requests</p>
					</div>
					<div class="kpi">
						<p class="label">Server errors</p>
						<p class="value">{formatRate(t.error_rate)}</p>
						<p class="sub">bots {formatShare(t.bot_share)} of requests</p>
					</div>
				</section>
				<section class="block">
					<h2>Sites</h2>
					<table class="tbl">
						<thead>
							<tr>
								<th>Site</th>
								<th class="r">Visitors</th>
								<th class="r">Page views</th>
								<th class="r">Trend</th>
								<th class="r">Requests</th>
								<th class="r">Avg response</th>
								<th class="r">Errors</th>
								<th class="r">Bots</th>
							</tr>
						</thead>
						<tbody>
							{#each overview.sites.filter((x) => x.requests > 0) as row (row.domain_id)}
								<tr>
									<td>{row.domain}</td>
									<td class="r">{fmt(row.visitors)}</td>
									<td class="r">{fmt(row.pageviews)}</td>
									<td class="r">{row.change_pct === null ? '—' : formatChange(row.change_pct)}</td>
									<td class="r">{fmt(row.requests)}</td>
									<td class="r">{formatMs(row.avg_response_ms)}</td>
									<td class="r">{formatRate(row.error_rate)}</td>
									<td class="r">{formatShare(row.bot_share)}</td>
								</tr>
							{/each}
						</tbody>
					</table>
					<p class="muted small">Sites without requests in the period are left out.</p>
				</section>
			{/if}

			<footer class="foot">
				Measured from the server's own access logs: no tracking script, no cookies, no visitor
				addresses kept. Countries: IP geolocation by DB-IP (db-ip.com), looked up on the server.
			</footer>
		{/if}
	</article>
</div>

{#snippet table(title: string, unit: string, items: KeyCount[], label: (k: string) => string, flags = false)}
	<section class="block">
		<h2>{title}</h2>
		{#if items.length === 0}
			<p class="muted small">Nothing in this period.</p>
		{:else}
			{@const max = Math.max(1, ...items.map((i) => i.count))}
			<table class="tbl">
				<thead><tr><th></th><th class="r">{unit}</th><th class="r">Share</th></tr></thead>
				<tbody>
					{#each items as kc (kc.key)}
						<tr>
							<td class="bar-cell">
								<span class="bar" style="width:{(kc.count / max) * 100}%"></span>
								<span class="bar-label">
									{#if flags && kc.key.length === 2}<CountryFlag code={kc.key} name={countryName(kc.key)} class="mr-1" />{/if}{label(kc.key)}
								</span>
							</td>
							<td class="r">{fmt(kc.count)}</td>
							<td class="r muted">{share(items, kc)}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		{/if}
	</section>
{/snippet}

<style>
	/* Always light: this is paper. */
	.report-page {
		min-height: 100vh;
		background: #e2e8f0;
		color: #0f172a;
		color-scheme: light;
		font-family: var(--font-sans);
		padding: 0 16px 32px;
		-webkit-print-color-adjust: exact;
		print-color-adjust: exact;
	}
	.toolbar {
		max-width: 210mm;
		margin: 0 auto;
		padding: 16px 0;
		display: flex;
		flex-wrap: wrap;
		gap: 12px;
		align-items: center;
		justify-content: space-between;
	}
	.btn {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		border: 1px solid #cbd5e1;
		background: #fff;
		color: #0f172a;
		border-radius: 8px;
		padding: 6px 12px;
		font-size: 14px;
	}
	.btn.primary {
		background: #1565c0;
		border-color: #1565c0;
		color: #fff;
	}
	.btn:disabled {
		opacity: 0.6;
	}
	.sheet {
		max-width: 210mm;
		margin: 0 auto;
		background: #fff;
		padding: 14mm;
		box-shadow: 0 4px 24px rgba(15, 23, 42, 0.12);
		border-radius: 4px;
	}
	.head {
		display: flex;
		justify-content: space-between;
		gap: 16px;
		border-bottom: 3px solid #1565c0;
		padding-bottom: 10px;
		margin-bottom: 12px;
	}
	.eyebrow {
		font-size: 11px;
		text-transform: uppercase;
		letter-spacing: 0.08em;
		color: #1565c0;
		font-weight: 600;
	}
	h1 {
		font-size: 24px;
		font-weight: 700;
		line-height: 1.25;
		word-break: break-word;
	}
	.period {
		font-size: 14px;
		margin-top: 2px;
	}
	.brand {
		text-align: right;
		font-size: 12px;
	}
	.logo {
		height: 28px;
		margin-left: auto;
		margin-bottom: 4px;
	}
	.muted {
		color: #64748b;
	}
	.small {
		font-size: 11px;
	}
	.note {
		font-size: 12px;
		color: #92400e;
		background: #fef3c7;
		border-radius: 6px;
		padding: 6px 10px;
		margin-bottom: 8px;
	}
	.kpis {
		display: grid;
		grid-template-columns: repeat(3, 1fr);
		gap: 8px;
		margin: 8px 0 6px;
	}
	.kpi {
		border: 1px solid #e2e8f0;
		border-radius: 8px;
		padding: 8px 10px;
		break-inside: avoid;
	}
	.kpi .label {
		font-size: 11px;
		color: #64748b;
	}
	.kpi .value {
		font-size: 20px;
		font-weight: 700;
		font-variant-numeric: tabular-nums;
	}
	.kpi .sub {
		font-size: 11px;
		color: #475569;
	}
	.block {
		margin-top: 14px;
		break-inside: avoid;
	}
	h2 {
		font-size: 14px;
		font-weight: 600;
		margin-bottom: 6px;
		color: #0d2652;
	}
	.grid2 {
		display: grid;
		grid-template-columns: 1fr 1fr;
		gap: 16px;
	}
	.tbl {
		width: 100%;
		border-collapse: collapse;
		font-size: 11.5px;
	}
	.tbl th {
		text-align: left;
		font-weight: 500;
		color: #64748b;
		border-bottom: 1px solid #e2e8f0;
		padding: 3px 4px;
	}
	.tbl td {
		padding: 3px 4px;
		border-bottom: 1px solid #f1f5f9;
		vertical-align: top;
		font-variant-numeric: tabular-nums;
	}
	.tbl tr {
		break-inside: avoid;
	}
	.r {
		text-align: right;
		white-space: nowrap;
	}
	.bar-cell {
		position: relative;
		max-width: 0;
		width: 100%;
	}
	.bar {
		position: absolute;
		inset: 2px auto 2px 0;
		background: rgba(21, 101, 192, 0.1);
		border-radius: 3px;
	}
	.bar-label {
		position: relative;
		display: block;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.statusbar {
		display: flex;
		height: 10px;
		border-radius: 99px;
		overflow: hidden;
		background: #f1f5f9;
	}
	.legend {
		display: flex;
		flex-wrap: wrap;
		gap: 12px;
		font-size: 11px;
		margin-top: 6px;
	}
	.legend i {
		display: inline-block;
		width: 8px;
		height: 8px;
		border-radius: 99px;
		margin-right: 4px;
	}
	.foot {
		margin-top: 18px;
		padding-top: 8px;
		border-top: 1px solid #e2e8f0;
		font-size: 10.5px;
		color: #64748b;
	}
	@media (max-width: 640px) {
		.kpis {
			grid-template-columns: repeat(2, 1fr);
		}
		.grid2 {
			grid-template-columns: 1fr;
		}
		.sheet {
			padding: 16px;
		}
	}
	@page {
		size: A4;
		margin: 12mm;
	}
	@media print {
		.no-print {
			display: none !important;
		}
		.report-page {
			background: #fff;
			padding: 0;
		}
		.sheet {
			max-width: none;
			box-shadow: none;
			padding: 0;
			border-radius: 0;
		}
		.kpis {
			grid-template-columns: repeat(3, 1fr);
		}
		.grid2 {
			grid-template-columns: 1fr 1fr;
		}
	}
</style>
