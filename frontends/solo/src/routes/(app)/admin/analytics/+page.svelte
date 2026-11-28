<script lang="ts">
	import { untrack } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		AlertTriangle,
		ArrowDown,
		ArrowDownRight,
		ArrowUp,
		ArrowUpRight,
		BarChart3,
		Bot,
		Download,
		Eye,
		FileText,
		Gauge,
		Info,
		Radio,
		RefreshCw,
		ShieldCheck,
		Users
	} from '@lucide/svelte';
	import {
		analyticsAdminApi,
		formatMs,
		formatPct,
		periodQuery,
		visitorsSinceNote,
		type AnalyticsOverview,
		type AnalyticsPeriod,
		type SiteOverview
	} from '$lib/api/analytics';
	import RangePicker from '$lib/components/analytics/range-picker.svelte';
	import { formatNumber } from '$lib/utils/format';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Tooltip from '$lib/components/ui/tooltip';

	type SortKey =
		| 'domain'
		| 'visitors'
		| 'pageviews'
		| 'change_pct'
		| 'requests'
		| 'avg_response_ms'
		| 'error_rate'
		| 'bot_share';

	let period = $state<AnalyticsPeriod>({ range: '7d' });
	let overview = $state<AnalyticsOverview | null>(null);
	let exporting = $state(false);
	let loading = $state(false);
	let loadError = $state('');
	let sortKey = $state<SortKey>('visitors');
	let sortDesc = $state(true);

	async function load() {
		loading = true;
		loadError = '';
		try {
			overview = await analyticsAdminApi.getSitesOverview(period);
		} catch (err) {
			loadError = err instanceof Error ? err.message : 'Could not load analytics.';
		} finally {
			loading = false;
		}
	}

	$effect(() => {
		void period;
		untrack(() => load());
	});

	async function exportCsv() {
		exporting = true;
		try {
			await analyticsAdminApi.exportSitesOverview(period);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not export');
		} finally {
			exporting = false;
		}
	}

	function openPdf() {
		window.open(`/analytics-report?scope=all&${periodQuery(period)}`, '_blank');
	}

	function setSort(key: SortKey) {
		if (sortKey === key) {
			sortDesc = !sortDesc;
		} else {
			sortKey = key;
			sortDesc = key !== 'domain';
		}
	}

	const sites = $derived.by(() => {
		if (!overview) return [] as SiteOverview[];
		const list = [...overview.sites];
		const dir = sortDesc ? -1 : 1;
		list.sort((a, b) => {
			if (sortKey === 'domain') return a.domain.localeCompare(b.domain) * dir;
			const av = a[sortKey] ?? -Infinity;
			const bv = b[sortKey] ?? -Infinity;
			if (av === bv) return a.domain.localeCompare(b.domain);
			return (av < bv ? -1 : 1) * dir;
		});
		return list;
	});

	const columns: { key: SortKey; label: string; align: 'left' | 'right' }[] = [
		{ key: 'domain', label: 'Site', align: 'left' },
		{ key: 'visitors', label: 'Visitors', align: 'right' },
		{ key: 'pageviews', label: 'Page views', align: 'right' },
		{ key: 'change_pct', label: 'Trend', align: 'right' },
		{ key: 'requests', label: 'Requests', align: 'right' },
		{ key: 'avg_response_ms', label: 'Avg response', align: 'right' },
		{ key: 'error_rate', label: 'Error rate', align: 'right' },
		{ key: 'bot_share', label: 'Bots', align: 'right' }
	];

	/** First day of the selected period (YYYY-MM-DD, or an instant for 24h). */
	function rangeStart(p: AnalyticsPeriod): string {
		if (p.range === 'custom') return p.from;
		const r = p.range;
		const now = new Date();
		if (r === '24h') {
			const h = new Date(now);
			h.setUTCMinutes(0, 0, 0);
			h.setUTCHours(h.getUTCHours() - 23);
			return h.toISOString();
		}
		const days = Number(r.replace('d', ''));
		const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - (days - 1)));
		return d.toISOString().slice(0, 10);
	}

	const sinceNote = $derived(
		overview && overview.totals.requests > 0
			? visitorsSinceNote(overview.visitors_since, rangeStart(period))
			: null
	);
</script>

<svelte:head>
	<title>Website Analytics - Amira Solo</title>
</svelte:head>

{#snippet trend(pct: number | null)}
	{#if pct === null}
		<span class="text-muted-foreground">–</span>
	{:else}
		<span
			class="inline-flex items-center gap-0.5 tabular-nums {pct > 0
				? 'text-emerald-600 dark:text-emerald-400'
				: pct < 0
					? 'text-red-600 dark:text-red-400'
					: 'text-muted-foreground'}"
		>
			{#if pct > 0}<ArrowUpRight class="h-3.5 w-3.5" />{:else if pct < 0}<ArrowDownRight class="h-3.5 w-3.5" />{/if}
			{pct > 0 ? '+' : ''}{pct}%
		</span>
	{/if}
{/snippet}

<div class="space-y-6">
	<PageHeader title="Website Analytics" description="How every website on this server is doing.">
		{#snippet actions()}
			<Button variant="outline" size="sm" href="/admin/analytics/live">
				<Radio class="mr-2 h-4 w-4 text-emerald-600" />
				Live
			</Button>
			<Button variant="outline" size="sm" onclick={load} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4 {loading ? 'animate-spin' : ''}" />
				Refresh
			</Button>
			<Button variant="outline" size="sm" onclick={exportCsv} disabled={exporting || !overview}>
				<Download class="mr-2 h-4 w-4" />
				Export CSV
			</Button>
			<Button variant="outline" size="sm" onclick={openPdf} disabled={!overview}>
				<FileText class="mr-2 h-4 w-4" />
				Download PDF
			</Button>
		{/snippet}
	</PageHeader>

	<div class="flex flex-wrap items-center justify-between gap-3">
		<RangePicker bind:period />
		<p class="flex items-center gap-2 text-sm text-muted-foreground">
			<ShieldCheck class="h-4 w-4 shrink-0" />
			Measured from your server's logs: no tracking script, no cookies.
		</p>
	</div>

	{#if loading && !overview}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			{#each Array(4) as _, i (i)}
				<Skeleton class="h-24 w-full" />
			{/each}
		</div>
		<Skeleton class="h-64 w-full" />
	{:else if loadError && !overview}
		<Card.Root>
			<Card.Content class="py-8 text-center">
				<AlertTriangle class="mx-auto h-12 w-12 text-destructive" />
				<p class="mt-2 text-destructive">{loadError}</p>
				<Button variant="outline" class="mt-4" onclick={load}>Try again</Button>
			</Card.Content>
		</Card.Root>
	{:else if overview}
		{#each overview.notes ?? [] as note (note)}
			<p class="-mt-3 flex items-center gap-1.5 text-xs text-amber-700 dark:text-amber-400">
				<Info class="h-3.5 w-3.5 shrink-0" />
				{note}
			</p>
		{/each}
		{@const t = overview.totals}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			<Card.Root>
				<Card.Content class="space-y-1">
					<div class="flex items-center gap-2 text-sm text-muted-foreground">
						<Users class="h-4 w-4 text-blue-500" />
						Visitors, all sites
						{#if overview.range !== '24h'}
							<Tooltip.Root>
								<Tooltip.Trigger aria-label="How visitors are counted">
									<Info class="h-3.5 w-3.5" />
								</Tooltip.Trigger>
								<Tooltip.Content>
									<p class="max-w-xs text-xs">Unique visitors per day, added up.</p>
								</Tooltip.Content>
							</Tooltip.Root>
						{/if}
					</div>
					<p class="text-2xl font-bold tabular-nums">{formatNumber(t.visitors)}</p>
					<p class="text-xs">{@render trend(t.change_pct)} <span class="text-muted-foreground">vs. previous</span></p>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content class="space-y-1">
					<div class="flex items-center gap-2 text-sm text-muted-foreground">
						<Eye class="h-4 w-4 text-teal-500" />
						Page views
					</div>
					<p class="text-2xl font-bold tabular-nums">{formatNumber(t.pageviews)}</p>
					<p class="text-xs text-muted-foreground">{formatNumber(t.requests)} requests in total</p>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content class="space-y-1">
					<div class="flex items-center gap-2 text-sm text-muted-foreground">
						<Gauge class="h-4 w-4 text-amber-500" />
						Avg response
					</div>
					<p class="text-2xl font-bold tabular-nums">{formatMs(t.avg_response_ms)}</p>
					<p class="text-xs text-muted-foreground">
						Server errors: {formatPct(t.error_rate, 2)} of all requests
					</p>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content class="space-y-1">
					<div class="flex items-center gap-2 text-sm text-muted-foreground">
						<Bot class="h-4 w-4 text-muted-foreground" />
						Bot traffic
					</div>
					<p class="text-2xl font-bold tabular-nums">{formatPct(t.bot_share, 0)}</p>
					<p class="text-xs text-muted-foreground">
						{formatNumber(t.bot_requests)} of {formatNumber(t.requests)} requests, all sites. Bots are excluded
						from visitors.
					</p>
				</Card.Content>
			</Card.Root>
		</div>

		<Card.Root>
			<Card.Header>
				<Card.Title>Sites</Card.Title>
				<Card.Description>
					Click a site to see its pages, referrers and devices. Error rate and bots are shares of each
					site's requests.
				</Card.Description>
				{#if sinceNote}
					<p class="flex items-center gap-1.5 text-xs text-muted-foreground">
						<Info class="h-3.5 w-3.5 shrink-0" />
						{sinceNote}
					</p>
				{/if}
			</Card.Header>
			<Card.Content>
				{#if sites.length === 0}
					<EmptyState
						icon={BarChart3}
						title="No websites yet"
						description="Add a website and its visits show here within 15 minutes of the first visit."
					/>
				{:else}
					<div class="overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									{#each columns as col (col.key)}
										<Table.Head class={col.align === 'right' ? 'text-right' : ''}>
											<button
												type="button"
												class="inline-flex items-center gap-1 hover:text-foreground"
												onclick={() => setSort(col.key)}
												aria-label="Sort by {col.label}"
											>
												{col.label}
												{#if sortKey === col.key}
													{#if sortDesc}<ArrowDown class="h-3 w-3" />{:else}<ArrowUp class="h-3 w-3" />{/if}
												{/if}
											</button>
										</Table.Head>
									{/each}
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each sites as site (site.domain_id)}
									<Table.Row>
										<Table.Cell class="font-medium">
											<a
												href="/domains/{site.domain_id}?tab=analytics"
												class="hover:underline"
											>
												{site.domain}
											</a>
										</Table.Cell>
										<Table.Cell class="text-right tabular-nums">{formatNumber(site.visitors)}</Table.Cell>
										<Table.Cell class="text-right tabular-nums">{formatNumber(site.pageviews)}</Table.Cell>
										<Table.Cell class="text-right">{@render trend(site.change_pct)}</Table.Cell>
										<Table.Cell class="text-right tabular-nums text-muted-foreground">
											{formatNumber(site.requests)}
										</Table.Cell>
										<Table.Cell class="text-right tabular-nums">{formatMs(site.avg_response_ms)}</Table.Cell>
										<Table.Cell class="text-right tabular-nums {site.error_rate >= 0.05 ? 'text-red-600 dark:text-red-400' : ''}">
											{site.requests > 0 ? formatPct(site.error_rate, 2) : '–'}
										</Table.Cell>
										<Table.Cell class="text-right tabular-nums text-muted-foreground">
											{site.requests > 0 ? formatPct(site.bot_share, 0) : '–'}
										</Table.Cell>
									</Table.Row>
								{/each}
								<Table.Row class="border-t-2 font-medium">
									<Table.Cell>All sites</Table.Cell>
									<Table.Cell class="text-right tabular-nums">{formatNumber(t.visitors)}</Table.Cell>
									<Table.Cell class="text-right tabular-nums">{formatNumber(t.pageviews)}</Table.Cell>
									<Table.Cell class="text-right">{@render trend(t.change_pct)}</Table.Cell>
									<Table.Cell class="text-right tabular-nums">{formatNumber(t.requests)}</Table.Cell>
									<Table.Cell class="text-right tabular-nums">{formatMs(t.avg_response_ms)}</Table.Cell>
									<Table.Cell class="text-right tabular-nums">
										{t.requests > 0 ? formatPct(t.error_rate, 2) : '–'}
									</Table.Cell>
									<Table.Cell class="text-right tabular-nums">
										{t.requests > 0 ? formatPct(t.bot_share, 0) : '–'}
									</Table.Cell>
								</Table.Row>
							</Table.Body>
						</Table.Root>
					</div>
				{/if}
			</Card.Content>
		</Card.Root>
	{/if}
</div>
