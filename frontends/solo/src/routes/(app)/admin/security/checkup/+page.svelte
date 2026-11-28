<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		checkupApi,
		CATEGORY_LABELS,
		SEVERITY_LABELS,
		SEVERITY_ORDER,
		isOpenFinding,
		scoreClass,
		severityClass,
		type CheckupFix,
		type CheckupOverview,
		type CheckupResult,
		type CheckupRun,
		type CheckupSeverity
	} from '$lib/api/security-checkup';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Switch } from '$lib/components/ui/switch';
	import { Textarea } from '$lib/components/ui/textarea';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Progress } from '$lib/components/ui/progress';
	import * as Card from '$lib/components/ui/card';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Select from '$lib/components/ui/select';
	import {
		ListChecks,
		Play,
		RefreshCw,
		Loader2,
		ChevronDown,
		ChevronRight,
		Wrench,
		ShieldCheck,
		ShieldOff,
		CircleCheck,
		CircleAlert,
		RotateCw,
		Sparkles,
		Save,
		Undo2
	} from '@lucide/svelte';

	let loading = $state(true);
	let overview = $state<CheckupOverview | null>(null);
	let history = $state<CheckupRun[]>([]);
	let running = $state<CheckupRun | null>(null);
	let starting = $state(false);
	let expanded = $state<Set<string>>(new Set());
	let showPassed = $state(false);
	let rechecking = $state<string | null>(null);
	const alive = new AbortController();

	// Schedule form
	let schedEnabled = $state(true);
	let schedTime = $state('03:30');
	let savingSchedule = $state(false);

	// Fix dialog
	let fixOpen = $state(false);
	let fixTarget = $state<CheckupResult | null>(null);
	let fixOffer = $state<CheckupFix | null>(null);
	let fixLoading = $state(false);
	let fixError = $state<string | null>(null);
	let applying = $state(false);

	// Accept-risk dialog
	let acceptOpen = $state(false);
	let acceptTarget = $state<CheckupResult | null>(null);
	let acceptReason = $state('');
	let acceptExpiry = $state('never');
	let accepting = $state(false);

	const EXPIRY_CHOICES: { value: string; label: string; days: number | null }[] = [
		{ value: 'never', label: 'Never expires', days: null },
		{ value: '30', label: '30 days', days: 30 },
		{ value: '90', label: '90 days', days: 90 },
		{ value: '180', label: '6 months', days: 180 },
		{ value: '365', label: '1 year', days: 365 }
	];

	async function load() {
		try {
			const [o, h] = await Promise.all([checkupApi.overview(), checkupApi.history(30)]);
			overview = o;
			history = h;
			schedEnabled = o.schedule.enabled;
			schedTime = o.schedule.time;
			if (o.running && !running) follow(o.running);
		} catch (err) {
			toast.error('Failed to load the security checkup', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	async function follow(run: CheckupRun) {
		running = run;
		while (!alive.signal.aborted) {
			await new Promise((r) => setTimeout(r, 1500));
			if (alive.signal.aborted) return;
			try {
				const { run: r } = await checkupApi.getRun(run.id);
				running = r;
				if (r.status !== 'running') break;
			} catch {
				// Transient error: keep polling.
			}
		}
		const done = running;
		running = null;
		if (done?.status === 'completed') {
			toast.success(`Checkup finished: score ${done.score ?? '--'} (${done.grade ?? '-'})`);
		} else if (done?.status === 'failed') {
			toast.error('The checkup failed', { description: done.error ?? undefined });
		}
		await load();
	}

	async function runNow() {
		starting = true;
		try {
			follow(await checkupApi.run());
		} catch (err) {
			toast.error('Could not start the checkup', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			starting = false;
		}
	}

	async function recheck(r: CheckupResult) {
		rechecking = r.check_id;
		try {
			const updated = await checkupApi.recheck(r.check_id);
			toast.success(`${r.title}: ${updated.status === 'pass' ? 'passes now' : updated.status}`);
			await load();
		} catch (err) {
			toast.error('Re-check failed', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			rechecking = null;
		}
	}

	async function openFix(r: CheckupResult) {
		fixTarget = r;
		fixOffer = r.fix;
		fixError = null;
		fixOpen = true;
		fixLoading = true;
		try {
			// Evaluated fresh: preconditions (e.g. root's SSH key) may have changed.
			fixOffer = await checkupApi.fixPreview(r.check_id);
		} catch (err) {
			fixError = err instanceof Error ? err.message : 'Unknown error';
		} finally {
			fixLoading = false;
		}
	}

	async function applyFix() {
		if (!fixTarget) return;
		applying = true;
		try {
			const report = await checkupApi.fix(fixTarget.check_id);
			if (report.resolved) {
				toast.success(report.message, { description: `${fixTarget.title}: passes now` });
			} else {
				toast.warning(report.message, {
					description: `${fixTarget.title}: ${report.result.finding}`
				});
			}
			fixOpen = false;
			await load();
		} catch (err) {
			fixError = err instanceof Error ? err.message : 'Unknown error';
		} finally {
			applying = false;
		}
	}

	function openAccept(r: CheckupResult) {
		acceptTarget = r;
		acceptReason = r.acceptance?.reason ?? '';
		acceptExpiry = 'never';
		acceptOpen = true;
	}

	async function saveAccept() {
		if (!acceptTarget || !acceptReason.trim()) return;
		accepting = true;
		try {
			const days = EXPIRY_CHOICES.find((c) => c.value === acceptExpiry)?.days ?? null;
			const expires = days ? new Date(Date.now() + days * 86400000).toISOString() : null;
			await checkupApi.accept(acceptTarget.check_id, acceptReason.trim(), expires);
			toast.success(`Accepted: ${acceptTarget.title}`);
			acceptOpen = false;
			await load();
		} catch (err) {
			toast.error('Could not accept the risk', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			accepting = false;
		}
	}

	async function unaccept(r: CheckupResult) {
		try {
			await checkupApi.unaccept(r.check_id);
			toast.success(`${r.title} counts again`);
			await load();
		} catch (err) {
			toast.error('Could not remove the acceptance', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	async function saveSchedule() {
		savingSchedule = true;
		try {
			const s = await checkupApi.saveSchedule({ enabled: schedEnabled, time: schedTime });
			if (overview) overview.schedule = s;
			toast.success(s.enabled ? `Daily checkup at ${s.time} (${s.timezone})` : 'Daily checkup turned off');
		} catch (err) {
			toast.error('Could not save the schedule', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			savingSchedule = false;
		}
	}

	function toggle(id: string) {
		const next = new Set(expanded);
		if (next.has(id)) next.delete(id);
		else next.add(id);
		expanded = next;
	}

	onMount(() => {
		load();
		return () => alive.abort();
	});

	const results = $derived(overview?.results ?? []);
	const latest = $derived(overview?.latest ?? null);
	const open = $derived(results.filter(isOpenFinding));
	const accepted = $derived(
		results.filter((r) => (r.status === 'fail' || r.status === 'warn') && r.acceptance_active)
	);
	const errors = $derived(results.filter((r) => r.status === 'error'));
	const passed = $derived(results.filter((r) => r.status === 'pass' || r.status === 'skipped'));

	/** Open findings grouped by severity, then category. */
	const grouped = $derived(
		SEVERITY_ORDER.map((sev) => {
			const items = open.filter((r) => r.severity === sev);
			const byCategory = new Map<string, CheckupResult[]>();
			for (const r of items) {
				const list = byCategory.get(r.category) ?? [];
				list.push(r);
				byCategory.set(r.category, list);
			}
			return { severity: sev as CheckupSeverity, count: items.length, categories: [...byCategory] };
		}).filter((g) => g.count > 0)
	);

	/** Score trend, oldest first. */
	const trend = $derived([...history].reverse().filter((r) => r.score !== null));
	const chart = $derived.by(() => {
		const w = 320;
		const h = 130;
		const pad = { l: 26, r: 8, t: 8, b: 10 };
		const n = trend.length;
		const x = (i: number) => pad.l + (n <= 1 ? (w - pad.l - pad.r) / 2 : (i * (w - pad.l - pad.r)) / (n - 1));
		const y = (s: number) => pad.t + ((100 - s) * (h - pad.t - pad.b)) / 100;
		const points = trend.map((r, i) => ({ x: x(i), y: y(r.score ?? 0), run: r }));
		return { w, h, pad, points, y, line: points.map((p) => `${p.x},${p.y}`).join(' ') };
	});

	function when(d: string | null | undefined): string {
		return d ? new Date(d).toLocaleString() : '--';
	}

	function items(r: CheckupResult): string[] {
		return Array.isArray(r.details?.items) ? (r.details.items as string[]) : [];
	}

	/** Details other than the item list, shown as key/value lines. */
	function extraDetails(r: CheckupResult): [string, string][] {
		return Object.entries(r.details ?? {})
			.filter(([k, v]) => k !== 'items' && v !== null && v !== '' && !(Array.isArray(v) && v.length === 0))
			.map(([k, v]) => {
				let text: string;
				if (Array.isArray(v)) text = v.join(', ');
				else if (typeof v === 'object') {
					text = Object.entries(v as Record<string, unknown>)
						.map(([a, b]) => `${a}: ${b}`)
						.join('\n');
				} else text = String(v);
				return [k.replace(/_/g, ' '), text];
			});
	}
</script>

<svelte:head>
	<title>{pageTitle('Security Checkup', $branding.panel_name)}</title>
</svelte:head>

{#snippet findingRow(r: CheckupResult, mode: 'open' | 'accepted' | 'error')}
	{@const isOpen = expanded.has(r.check_id)}
	<div class="rounded-md border" data-testid="checkup-finding" data-check-id={r.check_id}>
		<button
			type="button"
			class="flex w-full items-start gap-3 p-3 text-left hover:bg-muted/50"
			onclick={() => toggle(r.check_id)}
			aria-expanded={isOpen}
		>
			{#if isOpen}
				<ChevronDown class="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />
			{:else}
				<ChevronRight class="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />
			{/if}
			<div class="min-w-0 flex-1">
				<div class="flex flex-wrap items-center gap-2">
					<span class="font-medium [overflow-wrap:anywhere]">{r.title}</span>
					{#if mode !== 'error'}
						<Badge class={severityClass(r.severity)}>{SEVERITY_LABELS[r.severity]}</Badge>
					{/if}
					{#if r.status === 'warn'}
						<Badge variant="outline">warning</Badge>
					{/if}
					{#if r.is_new && mode === 'open'}
						<Badge variant="outline" class="gap-1 border-primary/40 text-primary">
							<Sparkles class="h-3 w-3" />new
						</Badge>
					{/if}
					{#if r.fix?.available && mode === 'open'}
						<Badge variant="outline" class="gap-1"><Wrench class="h-3 w-3" />fix available</Badge>
					{/if}
				</div>
				<p class="mt-1 text-sm text-muted-foreground [overflow-wrap:anywhere]">{r.finding}</p>
			</div>
		</button>
		{#if isOpen}
			<div class="space-y-3 border-t p-3 pl-10 text-sm">
				{#if items(r).length > 0}
					<ul class="list-disc space-y-0.5 pl-4 font-mono text-xs break-all">
						{#each items(r) as item, i (i)}
							<li>{item}</li>
						{/each}
					</ul>
				{/if}
				<div>
					<p class="text-xs font-semibold uppercase text-muted-foreground">Why it matters</p>
					<p>{r.why}</p>
				</div>
				<div>
					<p class="text-xs font-semibold uppercase text-muted-foreground">What to do</p>
					<p class="[overflow-wrap:anywhere]" data-testid="checkup-recommendation">{r.recommendation}</p>
				</div>
				{#if extraDetails(r).length > 0}
					<div class="space-y-1">
						{#each extraDetails(r) as [k, v] (k)}
							<p class="text-xs">
								<span class="font-semibold text-muted-foreground">{k}:</span>
								<span class="whitespace-pre-line break-all font-mono">{v}</span>
							</p>
						{/each}
					</div>
				{/if}
				{#if mode === 'accepted' && r.acceptance}
					<div class="rounded-md bg-muted/50 p-2 text-xs">
						<p><span class="font-semibold">Accepted risk:</span> {r.acceptance.reason}</p>
						<p class="text-muted-foreground">
							by {r.acceptance.accepted_by_email ?? 'an admin'} on {when(r.acceptance.accepted_at)} ·
							{r.acceptance.expires_at ? `expires ${when(r.acceptance.expires_at)}` : 'no expiry'}
						</p>
					</div>
				{/if}
				{#if mode === 'open' && r.fix && !r.fix.available && r.fix.blocked_reason}
					<p class="text-xs text-muted-foreground">
						<span class="font-semibold">Automatic fix unavailable:</span>
						{r.fix.blocked_reason}
					</p>
				{/if}
				<div class="flex flex-wrap gap-2 pt-1">
					{#if mode === 'open' && r.fix}
						<Button size="sm" onclick={() => openFix(r)} disabled={!r.fix.available}>
							<Wrench class="mr-1 h-4 w-4" />
							{r.fix.label}
						</Button>
					{/if}
					<Button size="sm" variant="outline" onclick={() => recheck(r)} disabled={rechecking !== null}>
						{#if rechecking === r.check_id}
							<Loader2 class="mr-1 h-4 w-4 animate-spin" />
						{:else}
							<RotateCw class="mr-1 h-4 w-4" />
						{/if}
						Re-check
					</Button>
					{#if mode === 'open'}
						<Button size="sm" variant="outline" onclick={() => openAccept(r)}>
							<ShieldOff class="mr-1 h-4 w-4" />
							Accept risk
						</Button>
					{:else if mode === 'accepted'}
						<Button size="sm" variant="outline" onclick={() => unaccept(r)}>
							<Undo2 class="mr-1 h-4 w-4" />
							Count it again
						</Button>
					{/if}
				</div>
			</div>
		{/if}
	</div>
{/snippet}

<div class="space-y-6">
	<PageHeader
		title="Security Checkup"
		description="Re-runs the security checks every day and recommends what to fix"
	>
		{#snippet actions()}
			<Button variant="outline" onclick={load} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
			<Button onclick={runNow} disabled={starting || running !== null} data-testid="checkup-run-now">
				{#if starting || running}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{:else}
					<Play class="mr-2 h-4 w-4" />
				{/if}
				Run checkup now
			</Button>
		{/snippet}
	</PageHeader>

	{#if running}
		<Card.Root data-testid="checkup-progress">
			<Card.Content class="space-y-2">
				<p class="text-sm">
					Checking… {running.checks_done} of {running.checks_total}
					{#if running.current_check}<span class="text-muted-foreground">— {running.current_check}</span>{/if}
				</p>
				<Progress value={running.checks_done} max={Math.max(running.checks_total, 1)} class="h-2" />
			</Card.Content>
		</Card.Root>
	{/if}

	{#if loading}
		<div class="grid gap-4 lg:grid-cols-3">
			{#each Array(3) as _, i (i)}
				<Skeleton class="h-40 w-full" />
			{/each}
		</div>
	{:else if overview}
		<div class="grid gap-4 lg:grid-cols-3">
			<!-- Score -->
			<Card.Root>
				<Card.Header class="pb-2">
					<Card.Title class="text-sm font-medium">Score</Card.Title>
				</Card.Header>
				<Card.Content>
					{#if latest}
						<div class="flex items-baseline gap-2">
							<span class="text-5xl font-bold {scoreClass(latest.score)}" data-testid="checkup-score">
								{latest.score ?? '--'}
							</span>
							<span class="text-muted-foreground">/ 100</span>
							<Badge variant="outline" class="text-lg {scoreClass(latest.score)}">{latest.grade}</Badge>
						</div>
						<div class="mt-3 flex flex-wrap gap-1.5">
							{#each SEVERITY_ORDER.slice(0, 4) as sev (sev)}
								<Badge class={severityClass(sev)}>{latest.counts[sev] ?? 0} {sev}</Badge>
							{/each}
						</div>
						<p class="mt-3 text-xs text-muted-foreground">
							{latest.counts.passed ?? 0} passed · {latest.counts.accepted ?? 0} accepted ·
							{latest.counts.new ?? 0} new · last run {when(latest.completed_at)} ({latest.trigger})
						</p>
					{:else}
						<p class="text-sm text-muted-foreground">
							No checkup has run yet. It takes about a minute and changes nothing on the server.
						</p>
					{/if}
					{#if overview.last_failed}
						<p class="mt-2 text-xs text-red-600 dark:text-red-400">
							Last attempt failed: {overview.last_failed.error}
						</p>
					{/if}
				</Card.Content>
			</Card.Root>

			<!-- History -->
			<Card.Root>
				<Card.Header class="pb-2">
					<Card.Title class="text-sm font-medium">Score history (last {trend.length} runs)</Card.Title>
				</Card.Header>
				<Card.Content>
					{#if trend.length === 0}
						<p class="text-sm text-muted-foreground">The trend appears after the first run.</p>
					{:else}
						<svg
							viewBox="0 0 {chart.w} {chart.h}"
							class="h-36 w-full"
							role="img"
							aria-label="Security score history"
						>
							{#each [0, 50, 100] as g (g)}
								<line
									x1={chart.pad.l}
									x2={chart.w - chart.pad.r}
									y1={chart.y(g)}
									y2={chart.y(g)}
									class="stroke-muted-foreground/20"
									stroke-dasharray="3 3"
								/>
								<text x="2" y={chart.y(g) + 4} class="fill-muted-foreground text-[11px]">{g}</text>
							{/each}
							{#if chart.points.length > 1}
								<polyline points={chart.line} fill="none" class="stroke-primary" stroke-width="2" />
							{/if}
							{#each chart.points as p (p.run.id)}
								<circle cx={p.x} cy={p.y} r="3.5" class="fill-primary">
									<title>{when(p.run.completed_at)}: {p.run.score} ({p.run.grade}) — {p.run.trigger}</title>
								</circle>
							{/each}
						</svg>
					{/if}
				</Card.Content>
			</Card.Root>

			<!-- Schedule -->
			<Card.Root>
				<Card.Header class="pb-2">
					<Card.Title class="text-sm font-medium">Daily checkup</Card.Title>
				</Card.Header>
				<Card.Content class="space-y-3">
					<div class="flex items-center justify-between gap-2">
						<Label for="checkup-enabled">Run every day</Label>
						<Switch id="checkup-enabled" bind:checked={schedEnabled} />
					</div>
					<div class="flex items-center justify-between gap-2">
						<Label for="checkup-time">At (server time, {overview.schedule.timezone})</Label>
						<Input id="checkup-time" type="time" class="w-32" bind:value={schedTime} disabled={!schedEnabled} />
					</div>
					<div class="flex flex-wrap items-center justify-between gap-2">
						<p class="text-xs text-muted-foreground">
							{#if overview.schedule.enabled && overview.schedule.next_run_at}
								Next run {when(overview.schedule.next_run_at)}
							{:else}
								Daily run is off
							{/if}
						</p>
						<Button size="sm" variant="outline" onclick={saveSchedule} disabled={savingSchedule}>
							<Save class="mr-1 h-4 w-4" />
							Save
						</Button>
					</div>
					<p class="text-xs text-muted-foreground">
						Admins are notified (Security → Notifications) when a daily run finds new critical or high
						findings, or the score drops. Fixes are never applied automatically.
					</p>
				</Card.Content>
			</Card.Root>
		</div>

		{#if latest}
			<!-- Findings -->
			<Card.Root>
				<Card.Header>
					<Card.Title class="flex items-center gap-2">
						<ListChecks class="h-5 w-5" />
						Findings ({open.length})
					</Card.Title>
					<Card.Description>
						Ordered by severity. Open one for why it matters and what to do; some can be fixed in one click.
					</Card.Description>
				</Card.Header>
				<Card.Content class="space-y-6">
					{#if open.length === 0}
						<div class="flex items-center gap-2 py-6 text-sm text-emerald-600 dark:text-emerald-400">
							<ShieldCheck class="h-5 w-5" />
							Nothing to fix — every check passed or was accepted.
						</div>
					{/if}
					{#each grouped as group (group.severity)}
						<div class="space-y-3" data-testid="checkup-severity-group" data-severity={group.severity}>
							<h3 class="flex items-center gap-2 text-sm font-semibold">
								<Badge class={severityClass(group.severity)}>{SEVERITY_LABELS[group.severity]}</Badge>
								<span class="text-muted-foreground">{group.count}</span>
							</h3>
							{#each group.categories as [category, list] (category)}
								<div class="space-y-2">
									<p class="text-xs font-medium uppercase tracking-wide text-muted-foreground">
										{CATEGORY_LABELS[category] ?? category}
									</p>
									{#each list as r (r.check_id)}
										{@render findingRow(r, 'open')}
									{/each}
								</div>
							{/each}
						</div>
					{/each}
				</Card.Content>
			</Card.Root>

			{#if accepted.length > 0}
				<Card.Root data-testid="checkup-accepted">
					<Card.Header>
						<Card.Title class="text-base">Accepted risks ({accepted.length})</Card.Title>
						<Card.Description>
							Known and accepted: they do not count against the score until they expire.
						</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-2">
						{#each accepted as r (r.check_id)}
							{@render findingRow(r, 'accepted')}
						{/each}
					</Card.Content>
				</Card.Root>
			{/if}

			{#if errors.length > 0}
				<Card.Root>
					<Card.Header>
						<Card.Title class="flex items-center gap-2 text-base">
							<CircleAlert class="h-4 w-4 text-yellow-500" />
							Checks that could not run ({errors.length})
						</Card.Title>
					</Card.Header>
					<Card.Content class="space-y-2">
						{#each errors as r (r.check_id)}
							{@render findingRow(r, 'error')}
						{/each}
					</Card.Content>
				</Card.Root>
			{/if}

			<Card.Root>
				<Card.Header>
					<button
						type="button"
						class="flex w-full items-center gap-2 text-left"
						onclick={() => (showPassed = !showPassed)}
						aria-expanded={showPassed}
						data-testid="checkup-passed-toggle"
					>
						{#if showPassed}
							<ChevronDown class="h-4 w-4" />
						{:else}
							<ChevronRight class="h-4 w-4" />
						{/if}
						<CircleCheck class="h-4 w-4 text-emerald-500" />
						<span class="font-semibold">Passed checks ({passed.length})</span>
					</button>
				</Card.Header>
				{#if showPassed}
					<Card.Content>
						<ul class="divide-y" data-testid="checkup-passed">
							{#each passed as r (r.check_id)}
								<li class="flex flex-col gap-0.5 py-2 sm:flex-row sm:items-baseline sm:gap-3" data-check-id={r.check_id}>
									<span class="text-sm font-medium sm:w-80 sm:shrink-0">
										{r.title}
										{#if r.status === 'skipped'}<span class="text-xs text-muted-foreground">(not applicable)</span>{/if}
									</span>
									<span class="text-xs text-muted-foreground">{r.finding}</span>
								</li>
							{/each}
						</ul>
					</Card.Content>
				{/if}
			</Card.Root>
		{/if}
	{/if}
</div>

<!-- Fix confirmation -->
<Dialog.Root bind:open={fixOpen}>
	<Dialog.Content class="sm:max-w-[560px]">
		<Dialog.Header>
			<Dialog.Title>{fixOffer?.label ?? 'Apply fix'}</Dialog.Title>
			<Dialog.Description>{fixTarget?.title}</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-3 text-sm">
			{#if fixLoading}
				<Skeleton class="h-16 w-full" />
			{:else if fixOffer}
				<div>
					<p class="text-xs font-semibold uppercase text-muted-foreground">What will change</p>
					<p data-testid="checkup-fix-description">{fixOffer.description}</p>
				</div>
				{#if !fixOffer.available && fixOffer.blocked_reason}
					<p class="rounded-md bg-yellow-500/10 p-2 text-yellow-800 dark:text-yellow-300">
						{fixOffer.blocked_reason}
					</p>
				{/if}
				<p class="text-xs text-muted-foreground">
					The change is recorded in the audit log, and the check runs again afterwards.
				</p>
			{/if}
			{#if fixError}
				<p class="rounded-md bg-red-500/10 p-2 text-red-700 dark:text-red-400" data-testid="checkup-fix-error">
					{fixError}
				</p>
			{/if}
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (fixOpen = false)} disabled={applying}>Cancel</Button>
			<Button
				onclick={applyFix}
				disabled={applying || fixLoading || !fixOffer?.available || fixError !== null}
				data-testid="checkup-fix-apply"
			>
				{#if applying}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{/if}
				Apply fix
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Accept risk -->
<Dialog.Root bind:open={acceptOpen}>
	<Dialog.Content class="sm:max-w-[520px]">
		<Dialog.Header>
			<Dialog.Title>Accept this risk</Dialog.Title>
			<Dialog.Description>
				{acceptTarget?.title} — it stops counting against the score and moves to "Accepted risks". It
				counts again when the acceptance expires.
			</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-4">
			<div class="space-y-2">
				<Label for="accept-reason">Reason (required)</Label>
				<Textarea
					id="accept-reason"
					bind:value={acceptReason}
					rows={3}
					maxlength={1000}
					placeholder="Why this is acceptable on this server, e.g. 'Port 8080 is our monitoring agent, allowed from the office IP only'"
				/>
			</div>
			<div class="space-y-2">
				<Label for="accept-expiry">Expires</Label>
				<Select.Root type="single" bind:value={acceptExpiry}>
					<Select.Trigger id="accept-expiry" class="w-full">
						{EXPIRY_CHOICES.find((c) => c.value === acceptExpiry)?.label}
					</Select.Trigger>
					<Select.Content>
						{#each EXPIRY_CHOICES as c (c.value)}
							<Select.Item value={c.value}>{c.label}</Select.Item>
						{/each}
					</Select.Content>
				</Select.Root>
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (acceptOpen = false)} disabled={accepting}>Cancel</Button>
			<Button onclick={saveAccept} disabled={accepting || !acceptReason.trim()} data-testid="checkup-accept-save">
				{#if accepting}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{/if}
				Accept risk
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
