<script lang="ts">
	import { formatMB } from '$lib/utils/format';
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { auth, type User } from '$lib/stores/auth';
	import { cn } from '$lib/utils';
	import { api } from '$lib/api/client';
	import { domainsApi } from '$lib/api/domains';
	import { monitoringApi } from '$lib/api/monitoring';
	// Solo Full: the license banner (the Community export's counterpart says
	// what Solo Full adds and loads nothing).
	import LicenseBanner, { loadLicenseStatus } from '$lib/components/license/license-banner.svelte';
	import ServerUsageCard from '$lib/components/dashboard/server-usage-card.svelte';
	import * as Card from '$lib/components/ui/card';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Separator } from '$lib/components/ui/separator';
	import {
		Globe,
		HardDrive,
		Cpu,
		MemoryStick,
		Activity,
		ArrowRight,
		FileText,
		Network,
		CheckCircle2,
		CircleMinus,
		XCircle,
		Server,
		Settings
	} from '@lucide/svelte';
	import type { ServerSnapshot, ServiceStatus, AuditLogEntry } from '$lib/types';
	import { isOffOptional } from '$lib/types';

	let currentUser = $state<User | null>(null);
	$effect(() => {
		const unsub = auth.subscribe((state) => {
			currentUser = state.user;
		});
		return unsub;
	});

	let loadingStats = $state(true);
	let snapshot = $state<ServerSnapshot | null>(null);

	// Server stats
	let totalDomains = $state(0);
	let recentAudit = $state<AuditLogEntry[]>([]);
	let services = $state<ServiceStatus[]>([]);
	let alertCount = $state(0);
	let licenseStatus = $state<Awaited<ReturnType<typeof loadLicenseStatus>>>(null);

	// Usage stats
	interface UsageItem {
		used: number;
		limit: number;
	}
	let usage = $state<{
		domains: UsageItem;
		email_accounts: UsageItem;
		databases: UsageItem;
		disk_mb: UsageItem;
		bandwidth_mb: UsageItem;
		plan_name: string | null;
	} | null>(null);

	// Optional services (ClamAV daemon, Docker) are off by default on small
	// servers; when off they are shown as "off" and left out of the count.
	let countedServices = $derived(services.filter((s) => !isOffOptional(s)));
	let activeServices = $derived(countedServices.filter((s) => s.active).length);

	onMount(async () => {
		try {
			const [snap, domains, auditRes, servicesList, alertsRes, usageData, licenseData] =
				await Promise.all([
					monitoringApi.snapshot().catch(() => null),
					domainsApi.listAll().catch(() => []),
					api
						.get<{ entries: AuditLogEntry[] }>('/admin/audit-log?per_page=5')
						.catch(() => null),
					monitoringApi.services().catch(() => []),
					monitoringApi.alertsCount().catch(() => ({ count: 0 })),
					api.get<typeof usage>('/auth/me/usage').catch(() => null),
					loadLicenseStatus()
				]);
			snapshot = snap;
			totalDomains = domains.length;
			recentAudit = auditRes?.entries ?? [];
			services = servicesList;
			alertCount = alertsRes?.count ?? 0;
			usage = usageData;
			licenseStatus = licenseData;
		} catch {
			// Silently handle
		} finally {
			loadingStats = false;
		}
	});

	function formatUptime(seconds: number): string {
		const days = Math.floor(seconds / 86400);
		const hours = Math.floor((seconds % 86400) / 3600);
		const mins = Math.floor((seconds % 3600) / 60);
		if (days > 0) return `${days}d ${hours}h ${mins}m`;
		if (hours > 0) return `${hours}h ${mins}m`;
		return `${mins}m`;
	}

	function formatAuditDate(dateStr: string): string {
		const d = new Date(dateStr);
		const now = new Date();
		const diffMs = now.getTime() - d.getTime();
		const diffMins = Math.floor(diffMs / 60000);
		if (diffMins < 1) return 'Just now';
		if (diffMins < 60) return `${diffMins}m ago`;
		const diffHours = Math.floor(diffMins / 60);
		if (diffHours < 24) return `${diffHours}h ago`;
		return d.toLocaleDateString();
	}

	function getStatBarColor(pct: number): string {
		if (pct < 50) return 'bg-emerald-500';
		if (pct < 80) return 'bg-amber-500';
		return 'bg-red-500';
	}

	function getStatTextColor(pct: number): string {
		if (pct < 50) return 'text-emerald-500';
		if (pct < 80) return 'text-amber-500';
		return 'text-red-500';
	}

	// Server stat percentages
	let cpuPct = $derived(snapshot ? Math.round(snapshot.cpu_usage_pct) : 0);
	let ramPct = $derived(snapshot ? Math.round(snapshot.ram_usage_pct) : 0);
	let diskPct = $derived(snapshot ? Math.round(snapshot.disk_usage_pct) : 0);
</script>

<svelte:head>
	<title>{pageTitle('Dashboard', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<!-- Welcome Header -->
	<div>
		<h1 class="text-2xl font-bold tracking-tight">
			Welcome back{currentUser?.username ? `, ${currentUser.username}` : ''}
		</h1>
		<p class="text-muted-foreground">Server overview and management.</p>
	</div>

	{#if loadingStats}
		<!-- Loading Skeleton -->
		<div class="space-y-6">
			<div class="flex flex-wrap gap-2">
				{#each Array(4) as _, i (i)}
					<Skeleton class="h-9 w-28 rounded-md" />
				{/each}
			</div>
			<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
				{#each Array(4) as _, i (i)}
					<Skeleton class="h-28 w-full rounded-xl" />
				{/each}
			</div>
			<div class="flex flex-col gap-6 lg:flex-row">
				<div class="flex-1 space-y-6">
					<Skeleton class="h-48 w-full" />
				</div>
				<div class="w-full lg:w-80 xl:w-96 shrink-0 space-y-6">
					<Skeleton class="h-48 w-full" />
					<Skeleton class="h-64 w-full" />
				</div>
			</div>
		</div>
	{:else}
		<!-- License Banner (Solo Full: the license; Community: what Solo Full adds) -->
		<LicenseBanner status={licenseStatus} />

		<!-- Quick Actions Bar -->
		<div class="flex flex-wrap gap-2">
			<Button variant="outline" size="sm" onclick={() => goto('/monitoring')}>
				<Activity class="mr-1.5 h-4 w-4" />
				Monitoring
			</Button>
			<Button variant="outline" size="sm" onclick={() => goto('/domains')}>
				<Globe class="mr-1.5 h-4 w-4" />
				Domains
			</Button>
			<Button variant="outline" size="sm" onclick={() => goto('/admin/audit-log')}>
				<FileText class="mr-1.5 h-4 w-4" />
				Audit Log
			</Button>
			<Button variant="outline" size="sm" onclick={() => goto('/admin/settings')}>
				<Settings class="mr-1.5 h-4 w-4" />
				Settings
			</Button>
		</div>

		<!-- Server Stat Cards -->
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">CPU Usage</Card.Title>
					<Cpu class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="flex items-baseline gap-1">
						<span class={cn('text-2xl font-bold', getStatTextColor(cpuPct))}>{cpuPct}%</span>
					</div>
					<div class="mt-2 h-2 w-full overflow-hidden rounded-full bg-secondary">
						<div
							class={cn('h-full rounded-full transition-all', getStatBarColor(cpuPct))}
							style="width: {cpuPct}%"
						></div>
					</div>
					{#if snapshot}
						<p class="mt-1 text-xs text-muted-foreground">Load: {snapshot.load_avg.toFixed(2)}</p>
					{/if}
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">RAM Usage</Card.Title>
					<MemoryStick class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="flex items-baseline gap-1">
						<span class={cn('text-2xl font-bold', getStatTextColor(ramPct))}>{ramPct}%</span>
					</div>
					<div class="mt-2 h-2 w-full overflow-hidden rounded-full bg-secondary">
						<div
							class={cn('h-full rounded-full transition-all', getStatBarColor(ramPct))}
							style="width: {ramPct}%"
						></div>
					</div>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Disk Usage</Card.Title>
					<HardDrive class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="flex items-baseline gap-1">
						<span class={cn('text-2xl font-bold', getStatTextColor(diskPct))}>{diskPct}%</span>
					</div>
					<div class="mt-2 h-2 w-full overflow-hidden rounded-full bg-secondary">
						<div
							class={cn('h-full rounded-full transition-all', getStatBarColor(diskPct))}
							style="width: {diskPct}%"
						></div>
					</div>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Network I/O</Card.Title>
					<Network class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					{#if snapshot}
						<div class="space-y-1">
							<div class="flex items-baseline justify-between">
								<span class="text-sm text-muted-foreground">RX</span>
								<span class="text-lg font-bold">{snapshot.net_rx_kbs.toFixed(1)} <span class="text-xs font-normal text-muted-foreground">KB/s</span></span>
							</div>
							<div class="flex items-baseline justify-between">
								<span class="text-sm text-muted-foreground">TX</span>
								<span class="text-lg font-bold">{snapshot.net_tx_kbs.toFixed(1)} <span class="text-xs font-normal text-muted-foreground">KB/s</span></span>
							</div>
						</div>
					{:else}
						<p class="text-2xl font-bold text-muted-foreground">-</p>
					{/if}
				</Card.Content>
			</Card.Root>
		</div>

		<!-- Two-Column Layout -->
		<div class="flex flex-col gap-6 lg:flex-row">
			<!-- Left Column -->
			<div class="flex-1 space-y-6">
				<!-- Service Status -->
				<Card.Root>
					<Card.Header class="pb-3">
						<Card.Title class="text-base flex items-center gap-2">
							<Server class="h-4 w-4" />
							Service Status
						</Card.Title>
						{#if services.length > 0}
							<Card.Description>
								{activeServices} of {countedServices.length} services running
							</Card.Description>
						{/if}
					</Card.Header>
					<Card.Content>
						{#if services.length === 0}
							<p class="py-4 text-center text-sm text-muted-foreground">Unable to fetch service status</p>
						{:else}
							<div class="flex flex-wrap gap-2">
								{#each services as svc (svc.name)}
									<div
										class={cn(
											'inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-sm font-medium',
											svc.active
												? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-800 dark:bg-emerald-950 dark:text-emerald-400'
												: isOffOptional(svc)
													? 'border-border bg-muted/40 text-muted-foreground'
													: 'border-red-200 bg-red-50 text-red-700 dark:border-red-800 dark:bg-red-950 dark:text-red-400'
										)}
										title={isOffOptional(svc) ? 'Optional — off by default to save memory' : undefined}
									>
										{#if svc.active}
											<CheckCircle2 class="h-3.5 w-3.5" />
										{:else if isOffOptional(svc)}
											<CircleMinus class="h-3.5 w-3.5" />
										{:else}
											<XCircle class="h-3.5 w-3.5" />
										{/if}
										{svc.display_name}
										{#if isOffOptional(svc)}
											<span class="text-xs font-normal">off</span>
										{/if}
									</div>
								{/each}
							</div>
						{/if}
					</Card.Content>
				</Card.Root>

				<!-- Usage Summary -->
				{#if usage}
					<Card.Root>
						<Card.Header class="pb-3">
							<Card.Title class="text-base flex items-center gap-2">
								<HardDrive class="h-4 w-4" />
								Resource Usage
							</Card.Title>
						</Card.Header>
						<Card.Content>
							<div class="grid gap-4 sm:grid-cols-3">
								<div class="text-center">
									<p class="text-2xl font-bold">{usage.domains.used}</p>
									<p class="text-xs text-muted-foreground">Domains</p>
								</div>
								<div class="text-center">
									<p class="text-2xl font-bold text-blue-500">{usage.email_accounts.used}</p>
									<p class="text-xs text-muted-foreground">Email Accounts</p>
								</div>
								<div class="text-center">
									<p class="text-2xl font-bold text-purple-500">{usage.databases.used}</p>
									<p class="text-xs text-muted-foreground">Databases</p>
								</div>
							</div>
							{#if usage.disk_mb}
								<Separator class="my-4" />
								<div class="space-y-2">
									<div class="flex justify-between text-sm">
										<span class="text-muted-foreground">Disk</span>
										<span class="font-medium">{formatMB(usage.disk_mb.used)} / {usage.disk_mb.limit === 0 ? 'Unlimited' : formatMB(usage.disk_mb.limit)}</span>
									</div>
									{#if usage.disk_mb.limit > 0}
										{@const diskUsePct = Math.round((usage.disk_mb.used / usage.disk_mb.limit) * 100)}
										<div class="h-2 w-full overflow-hidden rounded-full bg-secondary">
											<div
												class={cn('h-full rounded-full transition-all', getStatBarColor(diskUsePct))}
												style="width: {diskUsePct}%"
											></div>
										</div>
									{/if}
									<div class="flex justify-between text-sm">
										<span class="text-muted-foreground">Bandwidth</span>
										<span class="font-medium">{formatMB(usage.bandwidth_mb.used)} / {usage.bandwidth_mb.limit === 0 ? 'Unlimited' : formatMB(usage.bandwidth_mb.limit)}</span>
									</div>
								</div>
							{/if}
						</Card.Content>
					</Card.Root>
				{/if}
			</div>

			<!-- Right Column -->
			<div class="w-full lg:w-80 xl:w-96 shrink-0 space-y-6">
				<!-- What uses the server (per-workload usage) -->
				<ServerUsageCard />

				<!-- Server Info -->
				<Card.Root>
					<Card.Header class="pb-3">
						<Card.Title class="text-base flex items-center gap-2">
							<Server class="h-4 w-4" />
							Server Info
						</Card.Title>
					</Card.Header>
					<Card.Content class="space-y-2 text-sm">
						{#if snapshot}
							<div class="flex justify-between gap-2">
								<span class="text-muted-foreground shrink-0">Uptime</span>
								<span class="font-medium text-right">{formatUptime(snapshot.uptime_seconds)}</span>
							</div>
							<div class="flex justify-between gap-2">
								<span class="text-muted-foreground shrink-0">Load Average</span>
								<span class="font-medium text-right">{snapshot.load_avg.toFixed(2)}</span>
							</div>
							<Separator />
						{/if}
						<div class="flex justify-between gap-2">
							<span class="text-muted-foreground shrink-0">Domains</span>
							<span class="font-medium">{totalDomains}</span>
						</div>
						<div class="flex justify-between gap-2">
							<span class="text-muted-foreground shrink-0">Alerts</span>
							{#if alertCount > 0}
								<Badge variant="destructive" class="text-xs">{alertCount} unread</Badge>
							{:else}
								<span class="font-medium text-emerald-500">None</span>
							{/if}
						</div>
					</Card.Content>
				</Card.Root>

				<!-- Recent Activity -->
				<Card.Root>
					<Card.Header class="pb-3">
						<Card.Title class="text-base flex items-center gap-2">
							<FileText class="h-4 w-4" />
							Recent Activity
						</Card.Title>
					</Card.Header>
					<Card.Content>
						{#if recentAudit.length === 0}
							<p class="py-6 text-center text-sm text-muted-foreground">No recent activity</p>
						{:else}
							<div class="space-y-3">
								{#each recentAudit as entry (entry.id)}
									<div class="flex items-start gap-3">
										<Badge variant="secondary" class="mt-0.5 shrink-0 text-xs">
											{entry.action}
										</Badge>
										<div class="flex-1 min-w-0">
											<p class="text-sm truncate">
												{entry.resource_type ? `${entry.resource_type}` : 'System'}
											</p>
											<p class="text-xs text-muted-foreground">
												{formatAuditDate(entry.created_at)}
												{#if entry.ip_address}
													&middot; {entry.ip_address}
												{/if}
											</p>
										</div>
									</div>
									<Separator />
								{/each}
							</div>
						{/if}
					</Card.Content>
					<Card.Footer>
						<Button variant="outline" size="sm" onclick={() => goto('/admin/audit-log')}>
							View All
							<ArrowRight class="ml-1 h-3.5 w-3.5" />
						</Button>
					</Card.Footer>
				</Card.Root>
			</div>
		</div>
	{/if}
</div>
