<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { securityApi } from '$lib/api/security';
	import { pollJob, scanJobsApi } from '$lib/api/scan-jobs';
	import type { RootkitScan } from '$lib/types';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import {
		Scan,
		RefreshCw,
		Play,
		ShieldCheck,
		AlertTriangle,
		Info,
		ChevronDown,
		ChevronUp
	} from '@lucide/svelte';

	let loading = $state(true);
	let runningScanner = $state<string | null>(null);
	let latest = $state<RootkitScan | null>(null);
	let history = $state<RootkitScan[]>([]);
	let showRawOutput = $state(false);

	async function loadAll() {
		loading = true;
		try {
			const [latestRes, historyRes] = await Promise.all([
				securityApi.rootkitLatest(),
				securityApi.rootkitHistory()
			]);
			latest = latestRes;
			history = historyRes;
		} catch (err) {
			toast.error('Failed to load rootkit scan data', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	// Stops polling a running scan when the page is left.
	const pageAlive = new AbortController();

	/** Wait for scan `id` (running in the background) and show its result. */
	async function follow(id: number, scanner: string) {
		runningScanner = scanner;
		try {
			const done = await pollJob(() => scanJobsApi.getRootkit(id), { signal: pageAlive.signal });
			if (!done) return;
			await loadAll();
			// Show this run, even when it failed (latest lists completed scans only).
			latest = done;
			if (done.status === 'completed') {
				const review = done.warnings_count - (done.known_safe_count ?? 0);
				if (done.infected_count > 0) {
					toast.error(`${scanner}: ${done.infected_count} possible infection(s) found`);
				} else if (review > 0) {
					toast.warning(`${scanner} scan completed: ${review} warning(s) to review`);
				} else {
					toast.success(`${scanner} scan completed: nothing suspicious found`);
				}
			} else {
				showRawOutput = true;
				toast.error(`${scanner} scan failed`, {
					description: done.raw_output?.split('\n').find((l) => l.trim()) ?? undefined
				});
			}
		} finally {
			runningScanner = null;
		}
	}

	async function runScan(scanner: string) {
		runningScanner = scanner;
		try {
			// Rootkit scans take minutes; they run in the background.
			const started = await securityApi.runRootkitScan(scanner);
			toast.info(`${scanner} scan started — this takes a few minutes`);
			await follow(started.id, scanner);
		} catch (err) {
			toast.error(`Failed to run ${scanner}`, {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
			runningScanner = null;
		}
	}

	onMount(() => {
		loadAll().then(() => {
			const r = history.find((h) => h.status === 'running');
			if (r) follow(r.id, r.scanner);
		});
		return () => pageAlive.abort();
	});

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
	<title>Rootkit Scanner - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Rootkit Scanner"
		description="Scan for rootkits using rkhunter and chkrootkit"
	>
		{#snippet actions()}
			<Button variant="outline" onclick={loadAll} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	<!-- Scan Buttons -->
	<div class="flex flex-wrap gap-3">
		<Button onclick={() => runScan('rkhunter')} disabled={runningScanner !== null}>
			{#if runningScanner === 'rkhunter'}
				<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
				Running rkhunter...
			{:else}
				<Play class="mr-2 h-4 w-4" />
				Run rkhunter
			{/if}
		</Button>
		<Button variant="outline" onclick={() => runScan('chkrootkit')} disabled={runningScanner !== null}>
			{#if runningScanner === 'chkrootkit'}
				<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
				Running chkrootkit...
			{:else}
				<Play class="mr-2 h-4 w-4" />
				Run chkrootkit
			{/if}
		</Button>
	</div>

	{#if runningScanner}
		<div class="flex items-center gap-2 rounded-md border p-3 text-sm text-muted-foreground">
			<RefreshCw class="h-4 w-4 animate-spin" />
			{runningScanner} is scanning the server. This takes a few minutes; you can leave this page.
		</div>
	{/if}

	{#if loading}
		<Skeleton class="h-64 w-full" />
	{:else if !latest}
		<EmptyState
			icon={Scan}
			title="No rootkit scans yet"
			description="Run a rootkit scan to check for hidden malicious software."
		>
			{#snippet actions()}
				<Button onclick={() => runScan('rkhunter')}>
					<Play class="mr-2 h-4 w-4" />
					Run rkhunter
				</Button>
			{/snippet}
		</EmptyState>
	{:else}
		<!-- Latest Result -->
		<Card.Root>
			<Card.Header>
				<div class="flex items-center justify-between">
					<div>
						<Card.Title>Latest Scan: {latest.scanner}</Card.Title>
						<Card.Description>
							{formatDate(latest.completed_at)} - Duration: {latest.duration_secs !== null ? `${latest.duration_secs}s` : '--'}
						</Card.Description>
					</div>
					<Badge class={statusBadgeClass(latest.status)}>{latest.status}</Badge>
				</div>
			</Card.Header>
			<Card.Content class="space-y-4">
				<div class="flex gap-4">
					<div class="flex items-center gap-2 rounded-md border px-3 py-2">
						<AlertTriangle class="h-4 w-4 text-yellow-500" />
						<div>
							<p class="text-sm font-medium">{latest.warnings_count}</p>
							<p class="text-xs text-muted-foreground">Warnings</p>
						</div>
					</div>
					{#if latest.known_safe_count > 0}
						<div class="flex items-center gap-2 rounded-md border border-blue-200 bg-blue-50 px-3 py-2 dark:border-blue-900 dark:bg-blue-950/50">
							<Info class="h-4 w-4 text-blue-500" />
							<div>
								<p class="text-sm font-medium text-blue-700 dark:text-blue-400">{latest.known_safe_count}</p>
								<p class="text-xs text-muted-foreground">Known Safe</p>
							</div>
						</div>
					{/if}
					<div class="flex items-center gap-2 rounded-md border px-3 py-2">
						{#if latest.infected_count > 0}
							<AlertTriangle class="h-4 w-4 text-red-500" />
						{:else}
							<ShieldCheck class="h-4 w-4 text-emerald-500" />
						{/if}
						<div>
							<p class="text-sm font-medium" class:text-red-500={latest.infected_count > 0}>
								{latest.infected_count}
							</p>
							<p class="text-xs text-muted-foreground">Infections</p>
						</div>
					</div>
				</div>

				{#if latest.classified_findings && latest.classified_findings.length > 0}
					{#if latest.known_safe_count === latest.classified_findings.length}
						<div class="flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50 p-3 dark:border-emerald-900 dark:bg-emerald-950/50">
							<ShieldCheck class="h-4 w-4 shrink-0 text-emerald-500" />
							<p class="text-sm text-emerald-700 dark:text-emerald-400">
								All {latest.classified_findings.length} finding{latest.classified_findings.length === 1 ? '' : 's'} are known safe &mdash; normal files created by the web server and system services. No action needed.
							</p>
						</div>
					{/if}
					<div class="space-y-2">
						<p class="text-sm font-medium">Findings</p>
						{#each latest.classified_findings as finding, i (i)}
							{#if finding.known_safe}
								<div class="flex items-start gap-2 rounded-md border border-blue-200 bg-blue-50 p-3 dark:border-blue-900 dark:bg-blue-950/50">
									<Info class="mt-0.5 h-4 w-4 shrink-0 text-blue-500" />
									<div>
										<p class="text-sm">{finding.message}</p>
										<p class="mt-1 text-xs text-blue-600 dark:text-blue-400">{finding.reason}</p>
									</div>
								</div>
							{:else}
								<div class="flex items-start gap-2 rounded-md border border-yellow-200 bg-yellow-50 p-3 dark:border-yellow-900 dark:bg-yellow-950/50">
									<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-yellow-500" />
									<p class="text-sm">{finding.message}</p>
								</div>
							{/if}
						{/each}
					</div>
				{:else if latest.status === 'failed'}
					<div class="flex items-center gap-2 rounded-md border border-red-200 bg-red-50 p-3 dark:border-red-900 dark:bg-red-950/50">
						<AlertTriangle class="h-4 w-4 shrink-0 text-red-500" />
						<p class="text-sm text-red-700 dark:text-red-400">The scan did not complete — see the raw output.</p>
					</div>
				{:else if latest.status === 'completed'}
					<div class="flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50 p-3 dark:border-emerald-900 dark:bg-emerald-950/50">
						<ShieldCheck class="h-4 w-4 shrink-0 text-emerald-500" />
						<p class="text-sm text-emerald-700 dark:text-emerald-400">No rootkits or suspicious findings detected.</p>
					</div>
				{/if}

				{#if latest.raw_output}
					<button
						class="flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground"
						onclick={() => (showRawOutput = !showRawOutput)}
					>
						{#if showRawOutput}
							<ChevronUp class="h-4 w-4" />
							Hide raw output
						{:else}
							<ChevronDown class="h-4 w-4" />
							Show raw output
						{/if}
					</button>
					{#if showRawOutput}
						<pre class="max-h-96 overflow-auto rounded-md border bg-muted/50 p-4 text-xs font-mono leading-relaxed">{latest.raw_output}</pre>
					{/if}
				{/if}
			</Card.Content>
		</Card.Root>

		<!-- History -->
		{#if history.length > 0}
			<Card.Root>
				<Card.Header>
					<Card.Title>Scan History</Card.Title>
				</Card.Header>
				<Card.Content>
					<div class="rounded-md border overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Date</Table.Head>
									<Table.Head>Scanner</Table.Head>
									<Table.Head>Warnings</Table.Head>
									<Table.Head>Infections</Table.Head>
									<Table.Head>Status</Table.Head>
									<Table.Head>Duration</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each history as scan (scan.id)}
									<Table.Row>
										<Table.Cell class="text-sm whitespace-nowrap">
											{formatDate(scan.started_at)}
										</Table.Cell>
										<Table.Cell>
											<Badge variant="secondary">{scan.scanner}</Badge>
										</Table.Cell>
										<Table.Cell>{scan.warnings_count}</Table.Cell>
										<Table.Cell class={scan.infected_count > 0 ? 'text-red-500' : ''}>
											{scan.infected_count}
										</Table.Cell>
										<Table.Cell>
											<Badge class={statusBadgeClass(scan.status)}>
												{scan.status}
											</Badge>
										</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground">
											{scan.duration_secs !== null ? `${scan.duration_secs}s` : '--'}
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
				</Card.Content>
			</Card.Root>
		{/if}
	{/if}
</div>
