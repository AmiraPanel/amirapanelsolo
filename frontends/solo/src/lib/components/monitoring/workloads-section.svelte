<script lang="ts">
	import { onMount } from 'svelte';
	import { cn } from '$lib/utils';
	import { relativeTime } from '$lib/utils/format';
	import {
		monitoringApi,
		type ContainerUsage,
		type Workload,
		type WorkloadKind,
		type WorkloadRange,
		type WorkloadSeries,
		type WorkloadsOverview
	} from '$lib/api/monitoring';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Sheet from '$lib/components/ui/sheet';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { RefreshCw, Boxes, Layers, Container, Inbox, ArrowDown, ArrowUp } from '@lucide/svelte';
	import StackedKindChart from './stacked-kind-chart.svelte';
	import Sparkline from './sparkline.svelte';
	import WorkloadSeriesChart from './workload-series-chart.svelte';
	import {
		KIND_ORDER,
		formatBytesShort,
		formatCpu,
		formatRate,
		kindColor,
		kindLabel,
		workloadOwner
	} from './workload-kinds';

	/**
	 * Monitoring → Apps & services: what uses the server, per Docker
	 * container / Compose service, per runtime of the owner's sites (PHP,
	 * Node.js, Python, other apps) and per shared service, from the panel's
	 * one-minute samples (Solo port of Pro's Apps & accounts).
	 */
	const RANGES: WorkloadRange[] = ['1h', '24h', '7d', '30d'];
	const TOP_ROWS = 15;

	let range = $state<WorkloadRange>('1h');
	let data = $state<WorkloadsOverview | null>(null);
	let loading = $state(true);
	let error = $state<string | null>(null);

	let kindFilter = $state<WorkloadKind | 'all'>('all');
	let sortBy = $state<'cpu' | 'mem'>('cpu');
	let showAll = $state(false);

	// Drill-down
	let detail = $state<Workload | null>(null);
	let detailOpen = $state(false);
	let detailSeries = $state<WorkloadSeries | null>(null);
	let detailLoading = $state(false);
	let detailError = $state<string | null>(null);

	async function load() {
		loading = true;
		error = null;
		try {
			data = await monitoringApi.workloads(range);
		} catch (e) {
			error = e instanceof Error ? e.message : 'Could not load workload metrics';
		} finally {
			loading = false;
		}
	}

	function selectRange(r: WorkloadRange) {
		if (r === range) return;
		range = r;
		load();
		if (detail && detailOpen) loadDetail(detail);
	}

	async function loadDetail(w: Workload) {
		detailLoading = true;
		detailError = null;
		try {
			detailSeries = await monitoringApi.workloadSeries(w, range);
		} catch (e) {
			detailSeries = null;
			detailError = e instanceof Error ? e.message : 'Could not load the history';
		} finally {
			detailLoading = false;
		}
	}

	function openDetail(w: Workload) {
		detail = w;
		detailSeries = null;
		detailOpen = true;
		loadDetail(w);
	}

	function openContainer(c: ContainerUsage) {
		openDetail({
			kind: 'docker',
			account_id: c.account_id,
			account: c.account,
			name: c.name,
			domain: c.domain,
			cpu_pct: c.cpu_pct ?? 0,
			mem_bytes: c.mem_bytes ?? 0,
			mem_limit_bytes: c.mem_limit_bytes,
			net_rx_bps: c.net_rx_bps,
			net_tx_bps: c.net_tx_bps,
			spark: c.spark
		});
	}

	onMount(() => {
		load();
		// New samples arrive every minute; keep the short range current.
		const timer = setInterval(() => {
			if (range === '1h' && !document.hidden) load();
		}, 60_000);
		return () => clearInterval(timer);
	});

	// ── Derived ────────────────────────────────────────────────────────
	let byKind = $derived(data?.current.by_kind ?? []);
	let totalCpu = $derived(byKind.reduce((s, k) => s + k.cpu_pct, 0));
	let totalMem = $derived(byKind.reduce((s, k) => s + k.mem_bytes, 0));
	let cpuCapacity = $derived((data?.cores ?? 1) * 100);
	let memCapacity = $derived(data?.mem_total_bytes ?? 0);
	let hasTimeline = $derived((data?.timeline ?? []).some((p) => p.has_data));

	let presentKinds = $derived(KIND_ORDER.filter((k) => byKind.some((b) => b.kind === k)));

	let filtered = $derived.by(() => {
		const list = (data?.current.workloads ?? []).filter((w) => kindFilter === 'all' || w.kind === kindFilter);
		return [...list].sort((a, b) => (sortBy === 'cpu' ? b.cpu_pct - a.cpu_pct : b.mem_bytes - a.mem_bytes));
	});
	let visible = $derived(showAll ? filtered : filtered.slice(0, TOP_ROWS));

	let containers = $derived(data?.containers ?? []);
	let stale = $derived(
		!!data?.sampled_at && Date.now() - new Date(data.sampled_at).getTime() > 5 * 60_000
	);

	function pctOf(v: number, cap: number): number {
		return cap > 0 ? Math.min(100, (v / cap) * 100) : 0;
	}

	function containerMemLimit(c: ContainerUsage): number | null {
		if (c.mem_limit_bytes) return c.mem_limit_bytes;
		if (c.memory_limit_mb) return c.memory_limit_mb * 1024 * 1024;
		return null;
	}

	function barColor(pct: number): string {
		if (pct < 60) return 'bg-emerald-500';
		if (pct < 85) return 'bg-amber-500';
		return 'bg-red-500';
	}

	function statusClass(status: string | null): string {
		switch (status) {
			case 'running':
				return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/20';
			case 'error':
				return 'bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/20';
			case 'deploying':
			case 'building':
				return 'bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-500/20';
			default:
				return 'bg-muted text-muted-foreground';
		}
	}
</script>

<section id="apps" class="scroll-mt-20 space-y-6" aria-labelledby="apps-heading">
	<Card.Root>
		<Card.Header>
			<div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
				<div>
					<Card.Title id="apps-heading" class="flex items-center gap-2">
						<Layers class="h-5 w-5" />
						Apps &amp; services
					</Card.Title>
					<Card.Description>
						What uses the server: Docker containers and Compose services, your sites' PHP, Node.js, Python and
						other apps, and shared services. Sampled every minute.
						{#if data?.sampled_at}
							<span class={cn(stale && 'text-amber-600 dark:text-amber-400')}>
								Last sample {relativeTime(data.sampled_at)}{stale ? ' — is the panel running?' : ''}.
							</span>
						{/if}
					</Card.Description>
				</div>
				<div class="flex items-center gap-1">
					{#each RANGES as r (r)}
						<Button variant={range === r ? 'default' : 'outline'} size="sm" onclick={() => selectRange(r)} disabled={loading && range === r}>
							{r}
						</Button>
					{/each}
					<Button variant="ghost" size="icon" class="h-8 w-8" onclick={load} disabled={loading} aria-label="Refresh workloads">
						<RefreshCw class={cn('h-4 w-4', loading && 'animate-spin')} />
					</Button>
				</div>
			</div>
		</Card.Header>
		<Card.Content class="space-y-6">
			{#if loading && !data}
				<div class="grid gap-4 sm:grid-cols-2">
					<Skeleton class="h-16 w-full" />
					<Skeleton class="h-16 w-full" />
				</div>
				<div class="grid gap-6 lg:grid-cols-2">
					<Skeleton class="h-64 w-full rounded-md" />
					<Skeleton class="h-64 w-full rounded-md" />
				</div>
			{:else if error && !data}
				<div class="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground">
					<p>{error}</p>
					<Button variant="outline" size="sm" class="mt-3" onclick={load}>Try again</Button>
				</div>
			{:else if data && !data.sampled_at}
				<div class="flex flex-col items-center gap-2 rounded-md border border-dashed p-8 text-center">
					<Inbox class="h-8 w-8 text-muted-foreground" />
					<p class="font-medium">No samples yet</p>
					<p class="max-w-md text-sm text-muted-foreground">
						The panel records what each container, app and service uses once a minute. The first figures
						appear about two minutes after it starts.
					</p>
				</div>
			{:else if data}
				<!-- Right now: split of CPU and memory by kind -->
				<div class="grid gap-4 md:grid-cols-2">
					{#each [{ key: 'cpu', title: 'CPU now', total: totalCpu, cap: cpuCapacity }, { key: 'mem', title: 'Memory now', total: totalMem, cap: memCapacity }] as bar (bar.key)}
						<div class="space-y-2">
							<div class="flex items-baseline justify-between text-sm">
								<span class="font-medium">{bar.title}</span>
								<span class="text-muted-foreground">
									{bar.key === 'cpu' ? formatCpu(bar.total) : formatBytesShort(bar.total)}
									of {bar.key === 'cpu' ? `${data.cores} ${data.cores === 1 ? 'core' : 'cores'}` : formatBytesShort(bar.cap)}
								</span>
							</div>
							<div class="flex h-3 w-full overflow-hidden rounded-full bg-muted" role="img" aria-label="{bar.title} by kind">
								{#each byKind as k (k.kind)}
									{@const v = bar.key === 'cpu' ? k.cpu_pct : k.mem_bytes}
									{#if v > 0}
										<div
											class="h-full"
											style="width: {pctOf(v, bar.cap)}%; background-color: {kindColor(k.kind)}"
											title="{kindLabel(k.kind)}: {bar.key === 'cpu' ? formatCpu(v) : formatBytesShort(v)}"
										></div>
									{/if}
								{/each}
							</div>
							<div class="flex flex-wrap gap-x-3 gap-y-1 text-xs text-muted-foreground">
								{#each byKind.filter((k) => (bar.key === 'cpu' ? k.cpu_pct : k.mem_bytes) > 0) as k (k.kind)}
									<span class="inline-flex items-center gap-1">
										<span class="h-2 w-2 rounded-full" style="background-color: {kindColor(k.kind)}"></span>
										{kindLabel(k.kind)}
										<span class="font-medium text-foreground">
											{bar.key === 'cpu' ? formatCpu(k.cpu_pct) : formatBytesShort(k.mem_bytes)}
										</span>
									</span>
								{/each}
							</div>
						</div>
					{/each}
				</div>

				<!-- History: stacked by kind -->
				{#if hasTimeline}
					<div class="grid gap-6 lg:grid-cols-2">
						<div class="space-y-2">
							<h4 class="text-sm font-medium text-muted-foreground">CPU by kind <span class="font-normal">(100% = one core)</span></h4>
							<StackedKindChart timeline={data.timeline} metric="cpu" {range} />
						</div>
						<div class="space-y-2">
							<h4 class="text-sm font-medium text-muted-foreground">Memory by kind</h4>
							<StackedKindChart timeline={data.timeline} metric="mem" {range} />
						</div>
					</div>
				{:else}
					<p class="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground">
						No history in this range yet{range === '7d' || range === '30d' ? ' — longer ranges use hourly averages, the first one appears after a full hour' : ''}.
					</p>
				{/if}
			{/if}
		</Card.Content>
	</Card.Root>

	{#if data?.sampled_at}
		<!-- Top consumers -->
		<Card.Root>
			<Card.Header>
				<div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
					<div>
						<Card.Title class="flex items-center gap-2 text-base">
							<Boxes class="h-4 w-4" />
							Top consumers
						</Card.Title>
						<Card.Description>Last sample. Select a row for its history.</Card.Description>
					</div>
					<div class="flex items-center gap-1">
						<span class="mr-1 text-xs text-muted-foreground">Sort</span>
						<Button variant={sortBy === 'cpu' ? 'default' : 'outline'} size="sm" onclick={() => (sortBy = 'cpu')}>CPU</Button>
						<Button variant={sortBy === 'mem' ? 'default' : 'outline'} size="sm" onclick={() => (sortBy = 'mem')}>Memory</Button>
					</div>
				</div>
				<div class="flex flex-wrap gap-1.5 pt-2" role="group" aria-label="Filter by kind">
					<Button variant={kindFilter === 'all' ? 'secondary' : 'ghost'} size="sm" class="h-7 px-2.5 text-xs" onclick={() => (kindFilter = 'all')}>
						All
					</Button>
					{#each presentKinds as k (k)}
						<Button
							variant={kindFilter === k ? 'secondary' : 'ghost'}
							size="sm"
							class="h-7 gap-1.5 px-2.5 text-xs"
							onclick={() => (kindFilter = k)}
							aria-pressed={kindFilter === k}
						>
							<span class="h-2 w-2 rounded-full" style="background-color: {kindColor(k)}"></span>
							{kindLabel(k)}
						</Button>
					{/each}
				</div>
			</Card.Header>
			<Card.Content>
				{#if filtered.length === 0}
					<p class="py-6 text-center text-sm text-muted-foreground">Nothing of this kind is running.</p>
				{:else}
					<div class="overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Workload</Table.Head>
									<Table.Head class="hidden md:table-cell">Site</Table.Head>
									<Table.Head class="text-right">CPU</Table.Head>
									<Table.Head class="text-right">Memory</Table.Head>
									<Table.Head class="hidden sm:table-cell">Trend ({range})</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each visible as w (`${w.kind}|${w.account_id ?? ''}|${w.name}`)}
									<Table.Row class="cursor-pointer" onclick={() => openDetail(w)}>
										<Table.Cell>
											<button type="button" class="flex min-w-0 items-center gap-2 text-left" onclick={(e) => { e.stopPropagation(); openDetail(w); }}>
												<span class="h-2.5 w-2.5 shrink-0 rounded-full" style="background-color: {kindColor(w.kind)}"></span>
												<span class="min-w-0">
													<span class="block truncate font-medium">{w.name}</span>
													<span class="block text-xs text-muted-foreground">
														{kindLabel(w.kind)}<span class="md:hidden"> · {workloadOwner(w)}</span>
													</span>
												</span>
											</button>
										</Table.Cell>
										<Table.Cell class="hidden text-sm text-muted-foreground md:table-cell">{workloadOwner(w)}</Table.Cell>
										<Table.Cell class="text-right tabular-nums">{formatCpu(w.cpu_pct)}</Table.Cell>
										<Table.Cell class="text-right tabular-nums">{formatBytesShort(w.mem_bytes)}</Table.Cell>
										<Table.Cell class="hidden sm:table-cell">
											{#if w.spark}
												<Sparkline values={w.spark} color={kindColor(w.kind)} label="CPU trend of {w.name}" />
											{:else}
												<span class="text-xs text-muted-foreground">—</span>
											{/if}
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
					{#if filtered.length > TOP_ROWS}
						<div class="pt-3 text-center">
							<Button variant="ghost" size="sm" onclick={() => (showAll = !showAll)}>
								{showAll ? 'Show top ' + TOP_ROWS : `Show all ${filtered.length}`}
							</Button>
						</div>
					{/if}
				{/if}
			</Card.Content>
		</Card.Root>

		<!-- Docker -->
		<Card.Root>
			<Card.Header>
				<Card.Title class="flex items-center gap-2 text-base">
					<Container class="h-4 w-4" />
					Docker containers
				</Card.Title>
				<Card.Description>
					Every container against its limits: Docker-page apps, Compose services and anything else Docker runs.
				</Card.Description>
			</Card.Header>
			<Card.Content>
				{#if containers.length === 0}
					<p class="py-6 text-center text-sm text-muted-foreground">No Docker containers on this server.</p>
				{:else}
					<div class="overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Container</Table.Head>
									<Table.Head>Status</Table.Head>
									<Table.Head class="min-w-36">CPU</Table.Head>
									<Table.Head class="min-w-36">Memory</Table.Head>
									<Table.Head class="hidden lg:table-cell">Network</Table.Head>
									<Table.Head class="hidden sm:table-cell">Trend</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each containers as c (`${c.id ?? ''}|${c.account_id ?? ''}|${c.name}`)}
									{@const memLimit = containerMemLimit(c)}
									{@const cpuP = c.cpu_pct != null && c.cpu_limit_pct ? pctOf(c.cpu_pct, c.cpu_limit_pct) : null}
									{@const memP = c.mem_bytes != null && memLimit ? pctOf(c.mem_bytes, memLimit) : null}
									<Table.Row class={cn(c.cpu_pct != null && 'cursor-pointer')} onclick={() => c.cpu_pct != null && openContainer(c)}>
										<Table.Cell>
											<div class="min-w-0">
												<span class="block truncate font-medium">{c.name}</span>
												<span class="block truncate text-xs text-muted-foreground">
													{workloadOwner(c)}{c.source === 'compose' ? ' · Compose' : c.source === 'other' ? ' · not from the panel' : ''}
												</span>
											</div>
										</Table.Cell>
										<Table.Cell>
											<Badge variant="outline" class={statusClass(c.status)}>{c.status ?? 'unknown'}</Badge>
										</Table.Cell>
										<Table.Cell>
											{#if c.cpu_pct != null}
												<div class="space-y-1">
													<div class="flex justify-between gap-2 text-xs tabular-nums">
														<span>{formatCpu(c.cpu_pct)}</span>
														{#if c.cpu_limit_pct}<span class="text-muted-foreground">/ {formatCpu(c.cpu_limit_pct)}</span>{/if}
													</div>
													{#if cpuP != null}
														<div class="h-1.5 w-full overflow-hidden rounded-full bg-muted">
															<div class={cn('h-full rounded-full', barColor(cpuP))} style="width: {cpuP}%"></div>
														</div>
													{/if}
												</div>
											{:else}
												<span class="text-xs text-muted-foreground">—</span>
											{/if}
										</Table.Cell>
										<Table.Cell>
											{#if c.mem_bytes != null}
												<div class="space-y-1">
													<div class="flex justify-between gap-2 text-xs tabular-nums">
														<span>{formatBytesShort(c.mem_bytes)}</span>
														{#if memLimit}<span class="text-muted-foreground">/ {formatBytesShort(memLimit)}</span>{/if}
													</div>
													{#if memP != null}
														<div class="h-1.5 w-full overflow-hidden rounded-full bg-muted">
															<div class={cn('h-full rounded-full', barColor(memP))} style="width: {memP}%"></div>
														</div>
													{/if}
												</div>
											{:else}
												<span class="text-xs text-muted-foreground">{memLimit ? `limit ${formatBytesShort(memLimit)}` : '—'}</span>
											{/if}
										</Table.Cell>
										<Table.Cell class="hidden text-xs tabular-nums lg:table-cell">
											{#if c.net_rx_bps != null || c.net_tx_bps != null}
												<span class="inline-flex items-center gap-0.5"><ArrowDown class="h-3 w-3 text-emerald-500" />{formatRate(c.net_rx_bps)}</span>
												<span class="ml-2 inline-flex items-center gap-0.5"><ArrowUp class="h-3 w-3 text-cyan-500" />{formatRate(c.net_tx_bps)}</span>
											{:else}
												<span class="text-muted-foreground">—</span>
											{/if}
										</Table.Cell>
										<Table.Cell class="hidden sm:table-cell">
											{#if c.spark}
												<Sparkline values={c.spark} color={kindColor('docker')} label="CPU trend of {c.name}" />
											{:else}
												<span class="text-xs text-muted-foreground">—</span>
											{/if}
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
				{/if}
			</Card.Content>
		</Card.Root>
	{/if}
</section>

<Sheet.Root bind:open={detailOpen}>
	<Sheet.Content side="right" class="w-full overflow-y-auto sm:max-w-xl">
		{#if detail}
			<Sheet.Header>
				<Sheet.Title class="flex items-center gap-2">
					<span class="h-2.5 w-2.5 rounded-full" style="background-color: {kindColor(detail.kind)}"></span>
					{detail.name}
				</Sheet.Title>
				<Sheet.Description>{kindLabel(detail.kind)} · {workloadOwner(detail)}</Sheet.Description>
			</Sheet.Header>
			<div class="space-y-5 px-4 pb-6">
				<div class="flex items-center gap-1">
					{#each RANGES as r (r)}
						<Button variant={range === r ? 'default' : 'outline'} size="sm" onclick={() => selectRange(r)}>{r}</Button>
					{/each}
				</div>
				<div class="grid grid-cols-2 gap-3 text-sm">
					<div class="rounded-md border p-3">
						<p class="text-xs text-muted-foreground">CPU now</p>
						<p class="text-lg font-semibold tabular-nums">{formatCpu(detail.cpu_pct)}</p>
					</div>
					<div class="rounded-md border p-3">
						<p class="text-xs text-muted-foreground">Memory now</p>
						<p class="text-lg font-semibold tabular-nums">
							{formatBytesShort(detail.mem_bytes)}
							{#if detail.mem_limit_bytes}<span class="text-xs font-normal text-muted-foreground">/ {formatBytesShort(detail.mem_limit_bytes)}</span>{/if}
						</p>
					</div>
				</div>
				{#if detailLoading && !detailSeries}
					<Skeleton class="h-56 w-full rounded-md" />
				{:else if detailError}
					<p class="text-sm text-destructive">{detailError}</p>
				{:else if detailSeries && detailSeries.points.length > 0}
					<div class="space-y-2">
						<h4 class="text-sm font-medium text-muted-foreground">CPU and memory</h4>
						<WorkloadSeriesChart series={detailSeries} {range} view="usage" />
					</div>
					{#if detail.kind === 'docker' && detailSeries.points.some((p) => p.net_rx_bps != null)}
						<div class="space-y-2">
							<h4 class="text-sm font-medium text-muted-foreground">Network</h4>
							<WorkloadSeriesChart series={detailSeries} {range} view="network" />
						</div>
					{/if}
					<p class="text-xs text-muted-foreground">
						{range === '7d' || range === '30d' ? 'Hourly averages; peaks are the busiest minute of each hour.' : 'One-minute samples, averaged per point.'}
					</p>
				{:else}
					<p class="text-sm text-muted-foreground">No history in this range.</p>
				{/if}
			</div>
		{/if}
	</Sheet.Content>
</Sheet.Root>
