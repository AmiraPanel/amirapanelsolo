<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { securityApi } from '$lib/api/security';
	import { pollJob, scanJobsApi } from '$lib/api/scan-jobs';
	import type { LynisAudit } from '$lib/types';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Progress } from '$lib/components/ui/progress';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import {
		ClipboardCheck,
		RefreshCw,
		Play,
		AlertTriangle,
		Lightbulb,
		ChevronDown,
		ChevronUp
	} from '@lucide/svelte';

	let loading = $state(true);
	let running = $state(false);
	let latest = $state<LynisAudit | null>(null);
	let history = $state<LynisAudit[]>([]);
	let showSuggestions = $state(false);
	let showRawLog = $state(false);

	let scoreColor = $derived.by(() => {
		if (!latest?.hardening_index) return 'text-muted-foreground';
		if (latest.hardening_index >= 80) return 'text-emerald-500';
		if (latest.hardening_index >= 60) return 'text-yellow-500';
		return 'text-red-500';
	});

	async function loadAll() {
		loading = true;
		try {
			const [latestRes, historyRes] = await Promise.all([
				securityApi.lynisLatest(),
				securityApi.lynisHistory()
			]);
			latest = latestRes;
			history = historyRes;
		} catch (err) {
			toast.error('Failed to load Lynis data', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	// Stops polling a running audit when the page is left.
	const pageAlive = new AbortController();

	/** The newest audit, when it did not complete (shown as a notice). */
	let lastFailed = $derived(history[0]?.status === 'failed' ? history[0] : null);

	/** Wait for audit `id` (running in the background) and report the result. */
	async function follow(id: number) {
		running = true;
		try {
			const done = await pollJob(() => scanJobsApi.getLynis(id), { signal: pageAlive.signal });
			if (!done) return;
			if (done.status === 'completed') {
				toast.success(`Lynis audit completed: hardening index ${done.hardening_index ?? '--'}`);
			} else {
				toast.error('Lynis audit failed', {
					description: done.raw_log?.split('\n').find((l) => l.trim()) ?? undefined
				});
			}
			await loadAll();
		} finally {
			running = false;
		}
	}

	async function runAudit() {
		running = true;
		try {
			// The audit takes minutes; it runs in the background.
			const started = await securityApi.runLynis();
			toast.info('Lynis audit started — this takes a few minutes');
			history = [started, ...history.filter((h) => h.id !== started.id)];
			await follow(started.id);
		} catch (err) {
			toast.error('Failed to run Lynis audit', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			running = false;
		}
	}

	onMount(() => {
		loadAll().then(() => {
			// An audit started earlier (or by the weekly schedule) is still running.
			const r = history.find((h) => h.status === 'running');
			if (r) follow(r.id);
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
	<title>Lynis Audit - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Lynis Security Audit"
		description="System hardening assessment and security recommendations"
	>
		{#snippet actions()}
			<Button variant="outline" onclick={loadAll} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
			<Button onclick={runAudit} disabled={running}>
				{#if running}
					<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
					Running...
				{:else}
					<Play class="mr-2 h-4 w-4" />
					Run Audit
				{/if}
			</Button>
		{/snippet}
	</PageHeader>

	{#if running}
		<div class="flex items-center gap-2 rounded-md border p-3 text-sm text-muted-foreground">
			<RefreshCw class="h-4 w-4 animate-spin" />
			A Lynis audit is running. It takes a few minutes; you can leave this page.
		</div>
	{:else if lastFailed}
		<div class="flex items-start gap-2 rounded-md border border-red-200 bg-red-50 p-3 dark:border-red-900 dark:bg-red-950/50">
			<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-red-500" />
			<div class="min-w-0 text-sm text-red-700 dark:text-red-400">
				<p class="font-medium">The last audit ({formatDate(lastFailed.started_at)}) did not complete.</p>
				<pre class="mt-1 max-h-40 overflow-auto whitespace-pre-wrap text-xs">{lastFailed.raw_log ?? ''}</pre>
			</div>
		</div>
	{/if}

	{#if loading}
		<div class="grid gap-4 sm:grid-cols-3">
			{#each Array(3) as _, i (i)}
				<Card.Root>
					<Card.Header class="pb-2"><Skeleton class="h-4 w-24" /></Card.Header>
					<Card.Content><Skeleton class="h-12 w-20" /></Card.Content>
				</Card.Root>
			{/each}
		</div>
		<Skeleton class="h-64 w-full" />
	{:else if !latest}
		<EmptyState
			icon={ClipboardCheck}
			title="No audits yet"
			description="Run a Lynis security audit to assess your server's hardening level."
		>
			{#snippet actions()}
				<Button onclick={runAudit} disabled={running}>
					<Play class="mr-2 h-4 w-4" />
					Run Audit
				</Button>
			{/snippet}
		</EmptyState>
	{:else}
		<!-- Score & Summary Cards -->
		<div class="grid gap-4 sm:grid-cols-3">
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Hardening Index</Card.Title>
					<ClipboardCheck class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="text-4xl font-bold {scoreColor}">
						{latest.hardening_index ?? '--'}
					</div>
					<Progress
						value={latest.hardening_index ?? 0}
						max={100}
						class="mt-2 h-2"
					/>
					<p class="mt-1 text-xs text-muted-foreground">out of 100</p>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Warnings</Card.Title>
					<AlertTriangle class="h-4 w-4 text-yellow-500" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold">{latest.warnings_count}</div>
					<p class="text-xs text-muted-foreground">
						{latest.tests_performed} tests performed
					</p>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Suggestions</Card.Title>
					<Lightbulb class="h-4 w-4 text-blue-500" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold">{latest.suggestions_count}</div>
					<p class="text-xs text-muted-foreground">
						completed {formatDate(latest.completed_at)}
					</p>
				</Card.Content>
			</Card.Root>
		</div>

		<!-- Warnings -->
		{#if Array.isArray(latest.warnings) && latest.warnings.length > 0}
			<Card.Root>
				<Card.Header>
					<Card.Title>Warnings</Card.Title>
					<Card.Description>Issues that should be addressed</Card.Description>
				</Card.Header>
				<Card.Content>
					<div class="space-y-2">
						{#each latest.warnings as warning, i (i)}
							<div class="flex items-start gap-2 rounded-md border border-yellow-200 bg-yellow-50 p-3 dark:border-yellow-900 dark:bg-yellow-950/50">
								<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-yellow-500" />
								<p class="text-sm">{typeof warning === 'string' ? warning : JSON.stringify(warning)}</p>
							</div>
						{/each}
					</div>
				</Card.Content>
			</Card.Root>
		{/if}

		<!-- Suggestions (Collapsible) -->
		{#if Array.isArray(latest.suggestions) && latest.suggestions.length > 0}
			<Card.Root>
				<Card.Header>
					<button
						class="flex w-full items-center justify-between text-left"
						onclick={() => (showSuggestions = !showSuggestions)}
					>
						<div>
							<Card.Title>Suggestions ({latest.suggestions.length})</Card.Title>
							<Card.Description>Recommendations to improve security</Card.Description>
						</div>
						{#if showSuggestions}
							<ChevronUp class="h-4 w-4" />
						{:else}
							<ChevronDown class="h-4 w-4" />
						{/if}
					</button>
				</Card.Header>
				{#if showSuggestions}
					<Card.Content>
						<div class="space-y-2">
							{#each latest.suggestions as suggestion, i (i)}
								<div class="flex items-start gap-2 rounded-md border p-3">
									<Lightbulb class="mt-0.5 h-4 w-4 shrink-0 text-blue-500" />
									<p class="text-sm">{typeof suggestion === 'string' ? suggestion : JSON.stringify(suggestion)}</p>
								</div>
							{/each}
						</div>
					</Card.Content>
				{/if}
			</Card.Root>
		{/if}

		<!-- Raw Log -->
		{#if latest.raw_log}
			<Card.Root>
				<Card.Header>
					<button
						class="flex w-full items-center justify-between text-left"
						onclick={() => (showRawLog = !showRawLog)}
					>
						<div>
							<Card.Title>Raw Log</Card.Title>
						</div>
						{#if showRawLog}
							<ChevronUp class="h-4 w-4" />
						{:else}
							<ChevronDown class="h-4 w-4" />
						{/if}
					</button>
				</Card.Header>
				{#if showRawLog}
					<Card.Content>
						<pre class="max-h-96 overflow-auto rounded-md border bg-muted/50 p-4 text-xs font-mono leading-relaxed">{latest.raw_log}</pre>
					</Card.Content>
				{/if}
			</Card.Root>
		{/if}

		<!-- History -->
		{#if history.length > 0}
			<Card.Root>
				<Card.Header>
					<Card.Title>Audit History</Card.Title>
				</Card.Header>
				<Card.Content>
					<div class="rounded-md border overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Date</Table.Head>
									<Table.Head>Score</Table.Head>
									<Table.Head>Warnings</Table.Head>
									<Table.Head>Suggestions</Table.Head>
									<Table.Head>Status</Table.Head>
									<Table.Head>Duration</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each history as audit (audit.id)}
									<Table.Row>
										<Table.Cell class="text-sm whitespace-nowrap">
											{formatDate(audit.started_at)}
										</Table.Cell>
										<Table.Cell class="font-bold">
											{audit.hardening_index ?? '--'}
										</Table.Cell>
										<Table.Cell>{audit.warnings_count}</Table.Cell>
										<Table.Cell>{audit.suggestions_count}</Table.Cell>
										<Table.Cell>
											<Badge class={statusBadgeClass(audit.status)}>
												{audit.status}
											</Badge>
										</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground">
											{audit.duration_secs !== null ? `${audit.duration_secs}s` : '--'}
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
