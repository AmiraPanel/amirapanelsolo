<script lang="ts">
	import { onDestroy, untrack } from 'svelte';
	import type { Snippet } from 'svelte';
	import { Chart } from 'chart.js/auto';
	import { toast } from 'svelte-sonner';
	import {
		AlertTriangle,
		ArrowDownRight,
		ArrowUpRight,
		BarChart3,
		Bot,
		Download,
		Eye,
		Gauge,
		Globe,
		Info,
		Link2,
		Loader2,
		Monitor,
		Printer,
		RefreshCw,
		ShieldCheck,
		Users,
		FileText
	} from '@lucide/svelte';
	import {
		analyticsDomainApi,
		countryName,
		formatMs,
		formatPct,
		pctChange,
		periodQuery,
		readablePath,
		visitorsSinceNote,
		type AnalyticsPeriod,
		type DomainAnalytics,
		type KeyCount
	} from '$lib/api/analytics';
	import { formatNumber, relativeTime } from '$lib/utils/format';
	import RangePicker from './range-picker.svelte';
	import CountryFlag from './country-flag.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Tooltip from '$lib/components/ui/tooltip';
	import EmptyState from '$lib/components/common/empty-state.svelte';

	let {
		domainId,
		actions
	}: {
		domainId: string;
		/** Extra buttons next to Refresh (e.g. the detailed report). */
		actions?: Snippet;
	} = $props();

	let period = $state<AnalyticsPeriod>({ range: '7d' });
	let data = $state<DomainAnalytics | null>(null);
	let loading = $state(false);
	let error = $state('');
	let exporting = $state(false);

	let canvas = $state<HTMLCanvasElement | null>(null);
	let chart: Chart | null = null;

	async function load() {
		loading = true;
		error = '';
		try {
			data = await analyticsDomainApi.get(domainId, period);
		} catch (err) {
			error = err instanceof Error ? err.message : 'Could not load analytics.';
		} finally {
			loading = false;
		}
	}

	$effect(() => {
		// Reload when the site or the period changes.
		void domainId;
		void period;
		untrack(() => load());
	});

	async function exportCsv() {
		exporting = true;
		try {
			await analyticsDomainApi.exportReport(domainId, period);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not export');
		} finally {
			exporting = false;
		}
	}

	/** The print-ready report in a new tab; its button opens the browser's "Save as PDF". */
	function openPdf() {
		window.open(`/analytics-report?domain=${encodeURIComponent(domainId)}&${periodQuery(period)}`, '_blank');
	}

	const hasData = $derived(
		!!data &&
			(data.summary.requests > 0 ||
				(data.previous.visitors ?? 0) > 0 ||
				(data.previous.pageviews ?? 0) > 0)
	);

	const sinceNote = $derived(
		data && data.summary.requests > 0 ? visitorsSinceNote(data.visitors_since, data.series[0]?.t) : null
	);

	function pointLabel(t: string, hourly: boolean): string {
		const d = new Date(t);
		if (hourly) {
			return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
		}
		return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });
	}

	$effect(() => {
		const el = canvas;
		const d = data;
		if (!el || !d) {
			untrack(() => {
				chart?.destroy();
				chart = null;
			});
			return;
		}
		// The chart follows the loaded data (and its own range), never the
		// range button: while a new range loads, the old data stays drawn.
		const hourly = d.granularity ? d.granularity === 'hour' : d.range === '24h';
		const labels = d.series.map((p) => pointLabel(p.t, hourly));
		const visitors = d.series.map((p) => p.visitors);
		const pageviews = d.series.map((p) => p.pageviews);
		untrack(() => {
			chart?.destroy();
			chart = null;
		});
		// Create the chart once layout has settled (the tab panel is still
		// being laid out when it mounts), and without animations: a chart
		// built at the first, provisional width kept its points there (all
		// squeezed to the left of the axis) after the canvas grew.
		const frame = requestAnimationFrame(() => {
			if (!el.isConnected) return;
			chart?.destroy();
			chart = new Chart(el, {
				type: 'line',
				data: {
					labels,
					datasets: [
						{
							label: 'Visitors',
							data: visitors,
							borderColor: 'rgb(59, 130, 246)',
							backgroundColor: 'rgba(59, 130, 246, 0.12)',
							fill: true,
							tension: 0.3,
							cubicInterpolationMode: 'monotone',
							pointRadius: hourly ? 0 : 2,
							pointHoverRadius: 4,
							borderWidth: 2
						},
						{
							label: 'Page views',
							data: pageviews,
							borderColor: 'rgb(20, 184, 166)',
							backgroundColor: 'rgba(20, 184, 166, 0.08)',
							fill: true,
							tension: 0.3,
							cubicInterpolationMode: 'monotone',
							pointRadius: hourly ? 0 : 2,
							pointHoverRadius: 4,
							borderWidth: 2
						}
					]
				},
				options: {
					responsive: true,
					maintainAspectRatio: false,
					animation: false,
					interaction: { mode: 'index', intersect: false },
					scales: {
						y: {
							beginAtZero: true,
							ticks: { precision: 0 },
							grid: { color: 'rgba(128, 128, 128, 0.1)' }
						},
						x: {
							ticks: { maxTicksLimit: 12 },
							grid: { color: 'rgba(128, 128, 128, 0.1)' }
						}
					},
					plugins: {
						legend: {
							position: 'top',
							labels: { usePointStyle: true, pointStyle: 'circle' }
						}
					}
				}
			});
		});
		return () => cancelAnimationFrame(frame);
	});

	onDestroy(() => {
		chart?.destroy();
		chart = null;
	});

	function share(items: KeyCount[], count: number): number {
		const total = items.reduce((s, i) => s + i.count, 0);
		return total > 0 ? (count / total) * 100 : 0;
	}

	function referrerLabel(key: string): string {
		return key === '(direct)' ? 'Direct / none' : key;
	}

	const statusRows = $derived(
		data
			? [
					{ label: '2xx Success', value: data.status['2xx'], color: 'bg-emerald-500' },
					{ label: '3xx Redirect', value: data.status['3xx'], color: 'bg-blue-500' },
					{ label: '4xx Client error', value: data.status['4xx'], color: 'bg-yellow-500' },
					{ label: '5xx Server error', value: data.status['5xx'], color: 'bg-red-500' }
				]
			: []
	);

	const botShare = $derived(
		data && data.summary.requests > 0 ? data.summary.bot_requests / data.summary.requests : 0
	);
</script>

{#snippet change(now: number | null, before: number | null, lowerIsBetter = false)}
	{@const pct = now !== null && before !== null ? pctChange(now, before) : null}
	{#if pct === null}
		<span class="text-xs text-muted-foreground">No earlier data</span>
	{:else}
		{@const good = lowerIsBetter ? pct <= 0 : pct >= 0}
		<span
			class="inline-flex items-center gap-0.5 text-xs font-medium {pct === 0
				? 'text-muted-foreground'
				: good
					? 'text-emerald-600 dark:text-emerald-400'
					: 'text-red-600 dark:text-red-400'}"
		>
			{#if pct > 0}
				<ArrowUpRight class="h-3 w-3" />
			{:else if pct < 0}
				<ArrowDownRight class="h-3 w-3" />
			{/if}
			{pct > 0 ? '+' : ''}{pct}%
			<span class="font-normal text-muted-foreground">vs. previous</span>
		</span>
	{/if}
{/snippet}

{#snippet bars(items: KeyCount[], label: (k: string) => string, mono: boolean)}
	<ul class="space-y-2">
		{#each items.slice(0, 10) as item (item.key)}
			{@const pct = share(items, item.count)}
			<li class="relative overflow-hidden rounded-md">
				<div class="absolute inset-y-0 left-0 bg-primary/10" style="width: {pct}%"></div>
				<div class="relative flex items-center justify-between gap-3 px-2 py-1.5 text-sm">
					<span class="truncate {mono ? 'font-mono' : ''}" title={label(item.key)}>{label(item.key)}</span>
					<span class="shrink-0 tabular-nums text-muted-foreground">{formatNumber(item.count)}</span>
				</div>
			</li>
		{/each}
	</ul>
{/snippet}

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<RangePicker bind:period />
		<div class="flex flex-wrap gap-2">
			<Button variant="outline" size="sm" onclick={load} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4 {loading ? 'animate-spin' : ''}" />
				Refresh
			</Button>
			<Button variant="outline" size="sm" onclick={exportCsv} disabled={exporting || !data}>
				{#if exporting}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{:else}
					<Download class="mr-2 h-4 w-4" />
				{/if}
				Export CSV
			</Button>
			<Button variant="outline" size="sm" onclick={openPdf} disabled={!data}>
				<Printer class="mr-2 h-4 w-4" />
				Download PDF
			</Button>
			{@render actions?.()}
		</div>
	</div>

	<p class="flex items-center gap-2 text-sm text-muted-foreground">
		<ShieldCheck class="h-4 w-4 shrink-0" />
		Measured from your server's logs: no tracking script, no cookies.
	</p>

	{#if loading && !data}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			{#each Array(4) as _, i (i)}
				<Skeleton class="h-28 w-full" />
			{/each}
		</div>
		<Skeleton class="h-72 w-full" />
		<div class="grid gap-4 lg:grid-cols-2">
			<Skeleton class="h-64 w-full" />
			<Skeleton class="h-64 w-full" />
		</div>
	{:else if error && !data}
		<Card.Root>
			<Card.Content class="py-8 text-center">
				<AlertTriangle class="mx-auto h-12 w-12 text-destructive" />
				<p class="mt-2 text-destructive">{error}</p>
				<Button variant="outline" class="mt-4" onclick={load}>Try again</Button>
			</Card.Content>
		</Card.Root>
	{:else if data && !hasData}
		<Card.Root>
			<Card.Content>
				<EmptyState
					icon={BarChart3}
					title="No visits yet"
					description="Visits show here within 15 minutes of the first visit. The panel reads your web server's access log every 15 minutes."
				/>
			</Card.Content>
		</Card.Root>
	{:else if data}
		{#each data.notes ?? [] as note (note)}
			<p class="-mt-3 flex items-center gap-1.5 text-xs text-amber-700 dark:text-amber-400">
				<Info class="h-3.5 w-3.5 shrink-0" />
				{note}
			</p>
		{/each}
		{@const s = data.summary}
		<!-- KPI cards -->
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			<Card.Root>
				<Card.Content class="space-y-1">
					<div class="flex items-center gap-2 text-sm text-muted-foreground">
						<Users class="h-4 w-4 text-blue-500" />
						Visitors
						{#if data.range !== '24h'}
							<Tooltip.Root>
								<Tooltip.Trigger aria-label="How visitors are counted">
									<Info class="h-3.5 w-3.5" />
								</Tooltip.Trigger>
								<Tooltip.Content>
									<p class="max-w-xs text-xs">
										Unique visitors per day, added up. Someone who visits on two days counts twice.
									</p>
								</Tooltip.Content>
							</Tooltip.Root>
						{/if}
					</div>
					<p class="text-2xl font-bold tabular-nums">{formatNumber(s.visitors)}</p>
					{@render change(s.visitors, data.previous.visitors)}
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content class="space-y-1">
					<div class="flex items-center gap-2 text-sm text-muted-foreground">
						<Eye class="h-4 w-4 text-teal-500" />
						Page views
					</div>
					<p class="text-2xl font-bold tabular-nums">{formatNumber(s.pageviews)}</p>
					{@render change(s.pageviews, data.previous.pageviews)}
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content class="space-y-1">
					<div class="flex items-center gap-2 text-sm text-muted-foreground">
						<Gauge class="h-4 w-4 text-amber-500" />
						Avg response
					</div>
					<p class="text-2xl font-bold tabular-nums">{formatMs(s.avg_response_ms)}</p>
					{@render change(s.avg_response_ms, data.previous.avg_response_ms, true)}
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content class="space-y-1">
					<div class="flex items-center gap-2 text-sm text-muted-foreground">
						<AlertTriangle class="h-4 w-4 text-red-500" />
						Error rate
						<Tooltip.Root>
							<Tooltip.Trigger aria-label="What the error rate means">
								<Info class="h-3.5 w-3.5" />
							</Tooltip.Trigger>
							<Tooltip.Content>
								<p class="max-w-xs text-xs">Share of requests that failed with a server error (5xx).</p>
							</Tooltip.Content>
						</Tooltip.Root>
					</div>
					<p class="text-2xl font-bold tabular-nums">{formatPct(s.error_rate, 2)}</p>
					{@render change(s.error_rate, data.previous.error_rate, true)}
				</Card.Content>
			</Card.Root>
		</div>

		<!-- Chart -->
		<Card.Root>
			<Card.Header>
				<Card.Title>Visitors and page views</Card.Title>
				<Card.Description>
					{data.granularity === 'hour' ? (data.range === '24h' ? 'Per hour, last 24 hours.' : 'Per hour (UTC).') : 'Per day (UTC).'}
					Bots are not counted.
				</Card.Description>
				{#if sinceNote}
					<p class="flex items-center gap-1.5 text-xs text-muted-foreground">
						<Info class="h-3.5 w-3.5 shrink-0" />
						{sinceNote}
					</p>
				{/if}
			</Card.Header>
			<Card.Content>
				<div class="h-72">
					<canvas bind:this={canvas} aria-label="Visitors and page views chart"></canvas>
				</div>
			</Card.Content>
		</Card.Root>

		<div class="grid gap-4 lg:grid-cols-2">
			<!-- Top pages -->
			<Card.Root>
				<Card.Header>
					<Card.Title class="flex items-center gap-2"><FileText class="h-4 w-4" /> Top pages</Card.Title>
					<Card.Description>Page views per page.</Card.Description>
				</Card.Header>
				<Card.Content>
					{#if data.top_pages.length}
						{@render bars(data.top_pages, readablePath, true)}
					{:else}
						<p class="text-sm text-muted-foreground">No page views in this range.</p>
					{/if}
				</Card.Content>
			</Card.Root>

			<!-- Referrers -->
			<Card.Root>
				<Card.Header>
					<Card.Title class="flex items-center gap-2"><Link2 class="h-4 w-4" /> Referrers</Card.Title>
					<Card.Description>Where visits came from. Links within your own site are left out.</Card.Description>
				</Card.Header>
				<Card.Content>
					{#if data.referrers.length}
						{@render bars(data.referrers, referrerLabel, false)}
					{:else}
						<p class="text-sm text-muted-foreground">No visits in this range.</p>
					{/if}
				</Card.Content>
			</Card.Root>

			<!-- Countries -->
			<Card.Root>
				<Card.Header>
					<Card.Title class="flex items-center gap-2"><Globe class="h-4 w-4" /> Countries</Card.Title>
					<Card.Description>
						Page views by country, from this server's own GeoIP database (no address kept).
					</Card.Description>
				</Card.Header>
				<Card.Content>
					{#if data.countries?.length}
						<ul class="space-y-2">
							{#each data.countries.slice(0, 10) as item (item.key)}
								{@const pct = share(data.countries, item.count)}
								<li class="relative overflow-hidden rounded-md">
									<div class="absolute inset-y-0 left-0 bg-primary/10" style="width: {pct}%"></div>
									<div class="relative flex items-center justify-between gap-3 px-2 py-1.5 text-sm">
										<span class="flex min-w-0 items-center gap-1.5 truncate">
											{#if item.key.length === 2}<CountryFlag code={item.key} name={countryName(item.key)} />{/if}
											<span class="truncate">{countryName(item.key)}</span>
										</span>
										<span class="shrink-0 tabular-nums text-muted-foreground">{formatNumber(item.count)}</span>
									</div>
								</li>
							{/each}
						</ul>
					{:else}
						<p class="text-sm text-muted-foreground">No page views in this range.</p>
					{/if}
				</Card.Content>
			</Card.Root>

			<!-- Devices and browsers -->
			<Card.Root>
				<Card.Header>
					<Card.Title class="flex items-center gap-2"><Monitor class="h-4 w-4" /> Devices and browsers</Card.Title>
					<Card.Description>Share of page views.</Card.Description>
				</Card.Header>
				<Card.Content class="space-y-5">
					{#each [{ title: 'Devices', items: data.devices }, { title: 'Browsers', items: data.browsers }, { title: 'Operating systems', items: data.os }] as group (group.title)}
						<div>
							<p class="mb-2 text-xs font-medium uppercase tracking-wide text-muted-foreground">{group.title}</p>
							{#if group.items.length}
								<div class="flex flex-wrap gap-x-4 gap-y-1 text-sm">
									{#each group.items.slice(0, 6) as item (item.key)}
										<span>
											{item.key}
											<span class="tabular-nums text-muted-foreground">{share(group.items, item.count).toFixed(0)}%</span>
										</span>
									{/each}
								</div>
							{:else}
								<p class="text-sm text-muted-foreground">No data.</p>
							{/if}
						</div>
					{/each}
				</Card.Content>
			</Card.Root>

			<!-- Performance -->
			<Card.Root>
				<Card.Header>
					<Card.Title class="flex items-center gap-2"><Gauge class="h-4 w-4" /> Performance</Card.Title>
					<Card.Description>How fast and how reliably the server answered.</Card.Description>
				</Card.Header>
				<Card.Content class="space-y-5">
					<div class="grid grid-cols-2 gap-3">
						<div class="rounded-lg border p-3">
							<p class="text-lg font-semibold tabular-nums">{formatMs(s.avg_response_ms)}</p>
							<p class="text-xs text-muted-foreground">Average response</p>
						</div>
						<div class="rounded-lg border p-3">
							<p class="text-lg font-semibold tabular-nums">{formatMs(s.p95_response_ms)}</p>
							<p class="text-xs text-muted-foreground">95% of requests were faster than this</p>
						</div>
					</div>
					{#if s.avg_response_ms === null}
						<p class="text-xs text-muted-foreground">
							Response times appear for visits logged after this update.
						</p>
					{/if}
					<div class="grid grid-cols-2 gap-2">
						{#each statusRows as row (row.label)}
							<div class="flex items-center gap-2 text-sm">
								<span class="h-2.5 w-2.5 shrink-0 rounded-full {row.color}"></span>
								<span class="truncate text-muted-foreground">{row.label}</span>
								<span class="ml-auto tabular-nums">{formatNumber(row.value)}</span>
							</div>
						{/each}
					</div>
					<div class="flex items-start gap-2 rounded-lg bg-muted/50 p-3 text-sm">
						<Bot class="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />
						<p>
							<span class="font-medium">{formatPct(botShare, 0)}</span> of requests came from bots
							({formatNumber(s.bot_requests)} of {formatNumber(s.requests)}). Bots are excluded from
							visitors and page views.
						</p>
					</div>
				</Card.Content>
			</Card.Root>
		</div>

		{#if data.updated_at}
			<p class="text-xs text-muted-foreground">
				Last updated {relativeTime(data.updated_at)}. New visits are added every 15 minutes.
			</p>
		{/if}
	{/if}
</div>
