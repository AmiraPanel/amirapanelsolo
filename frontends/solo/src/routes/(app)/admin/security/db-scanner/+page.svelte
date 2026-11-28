<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { securityApi } from '$lib/api/security';
	import type { DbScanResult } from '$lib/types';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Select from '$lib/components/ui/select';
	import {
		DatabaseZap,
		RefreshCw,
		Play,
		ShieldCheck,
		AlertTriangle,
		XCircle
	} from '@lucide/svelte';

	let loading = $state(true);
	let scanning = $state(false);
	let dbType = $state('mysql');
	let mysqlResult = $state<DbScanResult | null>(null);
	let pgResult = $state<DbScanResult | null>(null);

	let activeResult = $derived(dbType === 'mysql' ? mysqlResult : pgResult);

	async function loadAll() {
		loading = true;
		try {
			const [mysql, pg] = await Promise.all([
				securityApi.dbScanLatest('mysql'),
				securityApi.dbScanLatest('postgresql')
			]);
			mysqlResult = mysql;
			pgResult = pg;
		} catch (err) {
			toast.error('Failed to load DB scan results', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	async function runScan() {
		scanning = true;
		try {
			const result = await securityApi.runDbScan(dbType);
			if (dbType === 'mysql') {
				mysqlResult = result;
			} else {
				pgResult = result;
			}
			if (result.critical_count > 0) {
				toast.warning(`Database scan complete: ${result.critical_count} critical issue(s) found`);
			} else if (result.warnings_count > 0) {
				toast.warning(`Database scan complete: ${result.warnings_count} warning(s) found`);
			} else {
				toast.success('Database scan complete: no issues found');
			}
		} catch (err) {
			toast.error('Failed to run DB scan', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			scanning = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	function severityBadgeClass(severity: string): string {
		switch (severity) {
			case 'critical':
				return 'bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/20';
			case 'warning':
				return 'bg-yellow-500/15 text-yellow-700 dark:text-yellow-400 border-yellow-500/20';
			case 'info':
				return 'bg-blue-500/15 text-blue-700 dark:text-blue-400 border-blue-500/20';
			default:
				return '';
		}
	}

	function formatDate(d: string | null): string {
		if (!d) return '--';
		return new Date(d).toLocaleString();
	}

	function statusBadgeClass(status: string): string {
		switch (status) {
			case 'completed':
				return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/20';
			case 'running':
				return 'bg-blue-500/15 text-blue-700 dark:text-blue-400 border-blue-500/20';
			case 'failed':
				return 'bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/20';
			default:
				return '';
		}
	}
</script>

<svelte:head>
	<title>DB Scanner - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Database Security Scanner"
		description="Scan MySQL and PostgreSQL databases for security misconfigurations"
	>
		{#snippet actions()}
			<Button variant="outline" onclick={loadAll} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	<!-- Controls -->
	<Card.Root>
		<Card.Header>
			<Card.Title>Run Database Scan</Card.Title>
			<Card.Description>
				Check database configuration for security issues, weak passwords, and misconfigurations.
			</Card.Description>
		</Card.Header>
		<Card.Content>
			<div class="flex flex-col gap-3 sm:flex-row sm:items-end">
				<div class="space-y-2">
					<Select.Root type="single" bind:value={dbType}>
						<Select.Trigger class="w-[200px]">
							{dbType === 'mysql' ? 'MySQL' : 'PostgreSQL'}
						</Select.Trigger>
						<Select.Content>
							<Select.Item value="mysql">MySQL</Select.Item>
							<Select.Item value="postgresql">PostgreSQL</Select.Item>
						</Select.Content>
					</Select.Root>
				</div>
				<Button onclick={runScan} disabled={scanning}>
					{#if scanning}
						<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
						Scanning...
					{:else}
						<Play class="mr-2 h-4 w-4" />
						Scan {dbType === 'mysql' ? 'MySQL' : 'PostgreSQL'}
					{/if}
				</Button>
			</div>
		</Card.Content>
	</Card.Root>

	<!-- Results -->
	{#if loading}
		<Skeleton class="h-64 w-full" />
	{:else if !activeResult}
		<EmptyState
			icon={DatabaseZap}
			title="No scan results for {dbType === 'mysql' ? 'MySQL' : 'PostgreSQL'}"
			description="Run a database scan to check for security issues."
		>
			{#snippet actions()}
				<Button onclick={runScan}>
					<Play class="mr-2 h-4 w-4" />
					Run Scan
				</Button>
			{/snippet}
		</EmptyState>
	{:else}
		<!-- Summary -->
		<div class="grid gap-4 sm:grid-cols-4">
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Status</Card.Title>
				</Card.Header>
				<Card.Content>
					<Badge class={statusBadgeClass(activeResult.status)}>
						{activeResult.status}
					</Badge>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Checks</Card.Title>
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold">{activeResult.total_checks}</div>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Warnings</Card.Title>
					<AlertTriangle class="h-4 w-4 text-yellow-500" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold" class:text-yellow-500={activeResult.warnings_count > 0}>
						{activeResult.warnings_count}
					</div>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Critical</Card.Title>
					<XCircle class="h-4 w-4 text-red-500" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold" class:text-red-500={activeResult.critical_count > 0}>
						{activeResult.critical_count}
					</div>
				</Card.Content>
			</Card.Root>
		</div>

		<!-- Findings -->
		<Card.Root>
			<Card.Header>
				<Card.Title>Findings</Card.Title>
				<Card.Description>
					Scanned at {formatDate(activeResult.completed_at)} - {activeResult.db_type}
				</Card.Description>
			</Card.Header>
			<Card.Content>
				{#if activeResult.findings.length === 0}
					<div class="flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50 p-3 dark:border-emerald-900 dark:bg-emerald-950/50">
						<ShieldCheck class="h-4 w-4 shrink-0 text-emerald-500" />
						<p class="text-sm text-emerald-700 dark:text-emerald-400">
							No security issues found. The database configuration looks good.
						</p>
					</div>
				{:else}
					<div class="rounded-md border overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Check</Table.Head>
									<Table.Head>Severity</Table.Head>
									<Table.Head>Message</Table.Head>
									<Table.Head>Recommendation</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each activeResult.findings as finding, i (i)}
									<Table.Row>
										<Table.Cell class="font-medium">{finding.check}</Table.Cell>
										<Table.Cell>
											<Badge class={severityBadgeClass(finding.severity)}>
												{finding.severity}
											</Badge>
										</Table.Cell>
										<Table.Cell class="text-sm max-w-xs">{finding.message}</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground max-w-xs">
											{finding.recommendation ?? '--'}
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
</div>
