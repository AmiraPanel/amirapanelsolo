<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		checkupApi,
		scoreClass,
		severityClass,
		type CheckupOverview,
		type CheckupRun
	} from '$lib/api/security-checkup';

	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Progress } from '$lib/components/ui/progress';
	import * as Card from '$lib/components/ui/card';
	import { ListChecks, Play, Loader2, ArrowRight, CalendarClock, Sparkles } from '@lucide/svelte';

	/** The Security Checkup at a glance, on the admin security dashboard. */

	let loading = $state(true);
	let overview = $state<CheckupOverview | null>(null);
	let running = $state<CheckupRun | null>(null);
	let starting = $state(false);
	const alive = new AbortController();

	async function load() {
		try {
			overview = await checkupApi.overview();
			if (overview.running && !running) follow(overview.running);
		} catch (err) {
			toast.error('Failed to load the security checkup', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	/** Poll a run until it finishes, then reload. */
	async function follow(run: CheckupRun) {
		running = run;
		while (!alive.signal.aborted) {
			await new Promise((r) => setTimeout(r, 2000));
			if (alive.signal.aborted) return;
			try {
				const { run: r } = await checkupApi.getRun(run.id);
				running = r;
				if (r.status !== 'running') break;
			} catch {
				// Transient (panel restart): keep polling.
			}
		}
		const finished = running;
		running = null;
		if (finished?.status === 'completed') {
			toast.success(`Security checkup finished: score ${finished.score ?? '--'} (${finished.grade ?? '-'})`);
		} else if (finished?.status === 'failed') {
			toast.error('Security checkup failed', { description: finished.error ?? undefined });
		}
		await load();
	}

	async function runNow() {
		starting = true;
		try {
			const run = await checkupApi.run();
			follow(run);
		} catch (err) {
			toast.error('Could not start the security checkup', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			starting = false;
		}
	}

	onMount(() => {
		load();
		return () => alive.abort();
	});

	const latest = $derived(overview?.latest ?? null);
	const counts = $derived(latest?.counts ?? {});
	const open = $derived(
		(counts.critical ?? 0) + (counts.high ?? 0) + (counts.medium ?? 0) + (counts.low ?? 0)
	);

	function when(d: string | null | undefined): string {
		return d ? new Date(d).toLocaleString() : '--';
	}
</script>

<Card.Root data-testid="checkup-card" class="border-primary/30">
	<Card.Header class="pb-3">
		<div class="flex flex-wrap items-start justify-between gap-3">
			<div class="flex items-start gap-2">
				<ListChecks class="mt-1 h-5 w-5 shrink-0 text-primary" />
				<div>
					<Card.Title>Security Checkup</Card.Title>
					<Card.Description>
						Re-checks the server's security every day and tells you what to fix
					</Card.Description>
				</div>
			</div>
			<div class="flex flex-wrap gap-2">
				<Button
					size="sm"
					onclick={runNow}
					disabled={starting || running !== null}
					data-testid="checkup-run-now"
				>
					{#if starting || running}
						<Loader2 class="mr-1 h-4 w-4 animate-spin" />
					{:else}
						<Play class="mr-1 h-4 w-4" />
					{/if}
					Run checkup now
				</Button>
				<Button size="sm" variant="outline" href="/admin/security/checkup">
					Details
					<ArrowRight class="ml-1 h-4 w-4" />
				</Button>
			</div>
		</div>
	</Card.Header>
	<Card.Content>
		{#if loading}
			<div class="flex items-center gap-6">
				<Skeleton class="h-16 w-24" />
				<Skeleton class="h-6 w-64" />
			</div>
		{:else}
			{#if running}
				<div class="mb-4 space-y-1" data-testid="checkup-progress">
					<p class="text-sm">
						Checking… {running.checks_done} of {running.checks_total}
						{#if running.current_check}
							<span class="text-muted-foreground">— {running.current_check}</span>
						{/if}
					</p>
					<Progress
						value={running.checks_done}
						max={Math.max(running.checks_total, 1)}
						class="h-2"
					/>
				</div>
			{/if}
			{#if latest}
				<div class="flex flex-wrap items-center gap-x-8 gap-y-4">
					<div class="flex items-baseline gap-2">
						<span class="text-4xl font-bold {scoreClass(latest.score)}" data-testid="checkup-score">
							{latest.score ?? '--'}
						</span>
						<span class="text-sm text-muted-foreground">/ 100</span>
						<Badge variant="outline" class="ml-1 text-base {scoreClass(latest.score)}">
							{latest.grade ?? '-'}
						</Badge>
					</div>
					<div class="flex flex-wrap gap-2">
						{#each [['critical', counts.critical], ['high', counts.high], ['medium', counts.medium], ['low', counts.low]] as [sev, n] (sev)}
							<Badge class={severityClass(String(sev))}>{n ?? 0} {sev}</Badge>
						{/each}
						{#if (counts.accepted ?? 0) > 0}
							<Badge variant="outline">{counts.accepted} accepted</Badge>
						{/if}
						{#if (counts.new ?? 0) > 0}
							<Badge variant="outline" class="gap-1">
								<Sparkles class="h-3 w-3" />{counts.new} new
							</Badge>
						{/if}
					</div>
				</div>
				<div class="mt-3 flex flex-wrap gap-x-6 gap-y-1 text-xs text-muted-foreground">
					<span>
						{open === 0 ? 'Nothing to fix' : `${open} finding${open === 1 ? '' : 's'} to review`} ·
						{counts.passed ?? 0} passed
					</span>
					<span>Last run {when(latest.completed_at)} ({latest.trigger})</span>
					{#if overview?.schedule.enabled && overview.schedule.next_run_at}
						<span class="inline-flex items-center gap-1">
							<CalendarClock class="h-3 w-3" />
							Next {when(overview.schedule.next_run_at)}
						</span>
					{:else if overview && !overview.schedule.enabled}
						<span>Daily run is off</span>
					{/if}
				</div>
			{:else if !running}
				<p class="text-sm text-muted-foreground">
					No checkup has run yet. Run one now — it takes about a minute and changes nothing.
				</p>
			{/if}
			{#if overview?.last_failed && !running}
				<p class="mt-2 text-xs text-red-600 dark:text-red-400">
					The last run failed: {overview.last_failed.error}
				</p>
			{/if}
		{/if}
	</Card.Content>
</Card.Root>
