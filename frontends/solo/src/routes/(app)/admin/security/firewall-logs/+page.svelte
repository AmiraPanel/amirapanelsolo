<script lang="ts">
	import IpAddress from '$lib/components/security/ip-address.svelte';
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { scanJobsApi, type FirewallLogStatsDetail } from '$lib/api/scan-jobs';
	import type { FirewallLogEntry } from '$lib/types';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Select from '$lib/components/ui/select';
	import {
		ScrollText,
		RefreshCw,
		ShieldOff,
		ShieldCheck,
		Search,
		Ban,
		TriangleAlert
	} from '@lucide/svelte';

	let loading = $state(true);
	let stats = $state<FirewallLogStatsDetail | null>(null);
	let logs = $state<FirewallLogEntry[]>([]);
	let logsTotal = $state(0);
	let logsPage = $state(1);
	let filterAction = $state('all');
	let filterSrcIp = $state('');
	let filterDstPort = $state('');

	const actionLabels: Record<string, string> = {
		all: 'All',
		BLOCK: 'Blocked',
		LIMIT: 'Rate-limited',
		ALLOW: 'Allowed',
		AUDIT: 'Audit'
	};

	let totalPages = $derived(Math.ceil(logsTotal / 50));

	async function loadAll() {
		loading = true;
		try {
			await Promise.all([loadStats(), loadLogs()]);
		} finally {
			loading = false;
		}
	}

	async function loadStats() {
		try {
			stats = await scanJobsApi.firewallLogStats();
		} catch (err) {
			toast.error('Failed to load firewall stats', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	async function loadLogs() {
		try {
			const params: { page?: number; per_page?: number; action?: string; src_ip?: string; dst_port?: number } = {
				page: logsPage,
				per_page: 50
			};
			if (filterAction && filterAction !== 'all') params.action = filterAction;
			if (filterSrcIp.trim()) params.src_ip = filterSrcIp.trim();
			const port = Number(filterDstPort.trim());
			if (filterDstPort.trim() && Number.isInteger(port) && port > 0 && port < 65536) params.dst_port = port;
			const res = await scanJobsApi.firewallLogs(params);
			logs = res.logs;
			logsTotal = res.total;
		} catch (err) {
			toast.error('Failed to load firewall logs', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	onMount(() => {
		loadAll();
	});

	function applyFilters() {
		logsPage = 1;
		loadLogs();
	}

	function clearFilters() {
		filterAction = 'all';
		filterSrcIp = '';
		filterDstPort = '';
		applyFilters();
	}

	function filterByIp(ip: string) {
		filterSrcIp = ip;
		applyFilters();
	}

	function formatDate(d: string): string {
		return new Date(d).toLocaleString();
	}
</script>

<svelte:head>
	<title>Firewall Logs - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Firewall Logs"
		description="View firewall activity and blocked connections"
	>
		{#snippet actions()}
			<Button variant="outline" onclick={loadAll} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	{#if stats && stats.log_source !== 'ok'}
		<div class="flex gap-2 rounded-md border border-yellow-500/30 bg-yellow-500/10 p-3 text-sm" data-testid="ufw-log-warning">
			<TriangleAlert class="mt-0.5 h-4 w-4 shrink-0 text-yellow-600" />
			<div>
				{#if stats.log_source === 'missing'}
					<p class="font-medium">UFW is not writing a log (/var/log/ufw.log does not exist).</p>
					<p class="text-muted-foreground">Turn firewall logging on with <code>sudo ufw logging low</code>; entries appear here within a minute.</p>
				{:else}
					<p class="font-medium">The panel cannot read /var/log/ufw.log.</p>
					<p class="text-muted-foreground">
						Add the panel user to the log group and restart the panel:
						<code class="break-all">sudo usermod -aG adm amira &amp;&amp; sudo systemctl restart amira-solo</code>
					</p>
				{/if}
			</div>
		</div>
	{/if}

	<!-- Stats Cards -->
	{#if loading}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
			{#each Array(3) as _, i (i)}
				<Card.Root>
					<Card.Header class="pb-2">
						<Skeleton class="h-4 w-20" />
					</Card.Header>
					<Card.Content>
						<Skeleton class="h-8 w-16" />
					</Card.Content>
				</Card.Root>
			{/each}
		</div>
	{:else if stats}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Blocked (24h)</Card.Title>
					<ShieldOff class="h-4 w-4 text-red-500" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold text-red-500">{stats.blocked_24h}</div>
					<p class="text-xs text-muted-foreground">connections blocked or rate-limited</p>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Allowed (24h)</Card.Title>
					<ShieldCheck class="h-4 w-4 text-emerald-500" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold text-emerald-500">{stats.allowed_24h}</div>
					<p class="text-xs text-muted-foreground">connections allowed</p>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Top Blocked IPs</Card.Title>
					<Ban class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					{#if stats.top_blocked_ips.length === 0}
						<p class="text-sm text-muted-foreground">None</p>
					{:else}
						<div class="space-y-1">
							{#each stats.top_blocked_ips.slice(0, 5) as entry (entry.ip)}
								<div class="flex items-center justify-between text-sm">
									<button type="button" class="hover:underline" onclick={() => filterByIp(entry.ip)} title="Show this address's entries">
										<IpAddress ip={entry.ip} class="text-sm" />
									</button>
									<Badge variant="destructive">{entry.count}</Badge>
								</div>
							{/each}
						</div>
					{/if}
				</Card.Content>
			</Card.Root>
		</div>
	{/if}

	<!-- Filters & Logs Table -->
	<Card.Root>
		<Card.Header>
			<Card.Title>Firewall Activity Log</Card.Title>
			<Card.Description>
				Connections UFW logged (read from /var/log/ufw.log every minute, kept 30 days)
				{#if stats?.last_parsed_at}· last read {formatDate(stats.last_parsed_at)}{/if}
			</Card.Description>
		</Card.Header>
		<Card.Content class="space-y-4">
			<!-- Filters -->
			<div class="flex flex-col gap-3 sm:flex-row">
				<div class="space-y-1">
					<Label for="sel-action">Action</Label>
					<Select.Root type="single" bind:value={filterAction}>
						<Select.Trigger id="sel-action" class="w-full sm:w-[150px]">
							{actionLabels[filterAction] ?? filterAction}
						</Select.Trigger>
						<Select.Content>
							{#each Object.entries(actionLabels) as [value, label] (value)}
								<Select.Item {value}>{label}</Select.Item>
							{/each}
						</Select.Content>
					</Select.Root>
				</div>
				<div class="flex-1 space-y-1">
					<Label for="filter-ip">Source IP</Label>
					<Input
						id="filter-ip"
						placeholder="1.2.3.4 or a prefix like 1.2.3."
						bind:value={filterSrcIp}
						onkeydown={(e) => e.key === 'Enter' && applyFilters()}
					/>
				</div>
				<div class="space-y-1">
					<Label for="filter-port">Destination port</Label>
					<Input
						id="filter-port"
						class="w-full sm:w-[140px]"
						inputmode="numeric"
						placeholder="e.g. 22"
						bind:value={filterDstPort}
						onkeydown={(e) => e.key === 'Enter' && applyFilters()}
					/>
				</div>
				<div class="flex items-end gap-2">
					<Button variant="outline" onclick={applyFilters}>
						<Search class="mr-2 h-4 w-4" />
						Filter
					</Button>
					<Button variant="ghost" onclick={clearFilters}>Clear</Button>
				</div>
			</div>

			{#if loading}
				<div class="space-y-2">
					{#each Array(5) as _, i (i)}
						<Skeleton class="h-12 w-full" />
					{/each}
				</div>
			{:else if logs.length === 0}
				<EmptyState
					icon={ScrollText}
					title="No log entries"
					description={logsTotal === 0 && filterAction === 'all' && !filterSrcIp.trim() && !filterDstPort.trim()
						? 'Nothing logged yet. UFW logs blocked connections once logging is on (sudo ufw logging low).'
						: 'No firewall log entries match the current filters.'}
				/>
			{:else}
				<p class="text-xs text-muted-foreground" data-testid="firewall-log-total">{logsTotal} matching entries</p>
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Time</Table.Head>
								<Table.Head>Action</Table.Head>
								<Table.Head>Protocol</Table.Head>
								<Table.Head>Source IP</Table.Head>
								<Table.Head>Src Port</Table.Head>
								<Table.Head>Dest IP</Table.Head>
								<Table.Head>Dst Port</Table.Head>
								<Table.Head>Interface</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each logs as log (log.id)}
								<Table.Row>
									<Table.Cell class="text-sm text-muted-foreground whitespace-nowrap">
										{formatDate(log.logged_at)}
									</Table.Cell>
									<Table.Cell>
										{#if log.action === 'BLOCK' || log.action === 'LIMIT'}
											<Badge variant="destructive">{log.action}</Badge>
										{:else if log.action === 'AUDIT'}
											<Badge variant="secondary">{log.action}</Badge>
										{:else}
											<Badge class="bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/20">
												{log.action}
											</Badge>
										{/if}
									</Table.Cell>
									<Table.Cell class="text-sm">{log.protocol ?? '--'}</Table.Cell>
									<Table.Cell class="font-mono text-sm">
										{#if log.src_ip}
											<button type="button" class="hover:underline" onclick={() => filterByIp(log.src_ip ?? '')}><IpAddress ip={log.src_ip} /></button>
										{:else}--{/if}
									</Table.Cell>
									<Table.Cell class="text-sm">{log.src_port ?? '--'}</Table.Cell>
									<Table.Cell class="font-mono text-sm">{log.dst_ip ?? '--'}</Table.Cell>
									<Table.Cell class="text-sm">{log.dst_port ?? '--'}</Table.Cell>
									<Table.Cell class="text-sm">{log.interface ?? '--'}</Table.Cell>
								</Table.Row>
							{/each}
						</Table.Body>
					</Table.Root>
				</div>

				{#if totalPages > 1}
					<div class="flex items-center justify-center gap-2">
						<Button
							variant="outline"
							size="sm"
							disabled={logsPage <= 1}
							onclick={() => { logsPage--; loadLogs(); }}
						>
							Previous
						</Button>
						<span class="text-sm text-muted-foreground">
							Page {logsPage} of {totalPages}
						</span>
						<Button
							variant="outline"
							size="sm"
							disabled={logsPage >= totalPages}
							onclick={() => { logsPage++; loadLogs(); }}
						>
							Next
						</Button>
					</div>
				{/if}
			{/if}
		</Card.Content>
	</Card.Root>
</div>
