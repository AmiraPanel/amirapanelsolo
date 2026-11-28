<script lang="ts">
	import { onMount, onDestroy } from 'svelte';
	import { toast } from 'svelte-sonner';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Switch } from '$lib/components/ui/switch';
	import * as Select from '$lib/components/ui/select';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Alert from '$lib/components/ui/alert';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Collapsible from '$lib/components/ui/collapsible';
	import {
		osUpdatesApi,
		type OsUpdateStatus,
		type OsUpdateSettings,
		type OsUpdateRun,
		type OsUpdateRunDetail,
		type OsUpdateRunStatus,
		type OsUpdateSnapshot,
		type ClassifiedUpdate,
		type UpdateClass,
		type RebootPolicy,
		type DigestFrequency
	} from '$lib/api/server';
	import {
		RefreshCw,
		Loader2,
		AlertTriangle,
		CheckCircle2,
		Save,
		Search,
		PackageCheck,
		CalendarClock,
		ChevronDown,
		Power
	} from '@lucide/svelte';

	const CLASSES: { key: UpdateClass; title: string; explain: string }[] = [
		{
			key: 'automatic',
			title: 'Automatic',
			explain: 'Security patches in the same version line; applied as soon as they are found, sites checked before and after.'
		},
		{
			key: 'window',
			title: 'Maintenance window',
			explain:
				'Docker engine, database servers, the kernel and non-security updates; only inside the window, never while backups or Docker builds run.'
		},
		{
			key: 'ask_first',
			title: 'Ask first',
			explain: 'New version lines or unknown repositories; never installed by the panel.'
		}
	];

	const REBOOT_POLICIES: { value: RebootPolicy; label: string }[] = [
		{
			value: 'critical_kernel',
			label: 'Only in the window, for a new kernel that fixes a known exploited or critical issue'
		},
		{ value: 'never', label: 'Never, I reboot myself' }
	];

	const DIGESTS: { value: DigestFrequency; label: string }[] = [
		{ value: 'daily', label: 'Daily' },
		{ value: 'weekly', label: 'Weekly' },
		{ value: 'off', label: 'Off' }
	];

	let status = $state<OsUpdateStatus | null>(null);
	let runs = $state<OsUpdateRun[]>([]);
	let loading = $state(true);
	let refreshing = $state(false);
	let checking = $state(false);

	// Apply confirmations.
	let applyAutoOpen = $state(false);
	let applyWindowOpen = $state(false);
	let pollTimer: ReturnType<typeof setTimeout> | null = null;
	let pollUntil = 0;
	let announce = false;
	let polling = $state(false);

	// Settings form (filled from the saved settings).
	let form = $state<OsUpdateSettings>({
		window_start: '04:00',
		window_minutes: 120,
		automatic_enabled: true,
		window_enabled: true,
		ask_first_notify: true,
		reboot_policy: 'critical_kernel',
		digest: 'weekly'
	});
	let saved = $state<OsUpdateSettings | null>(null);
	let saving = $state(false);
	let saveError = $state<string | null>(null);

	// Run detail dialog.
	let detailOpen = $state(false);
	let detailLoading = $state(false);
	let detail = $state<OsUpdateRunDetail | null>(null);

	onMount(() => {
		load();
	});
	onDestroy(() => {
		if (pollTimer) clearTimeout(pollTimer);
	});

	function fillForm(s: OsUpdateSettings) {
		saved = { ...s };
		form = { ...s };
	}

	async function load() {
		try {
			const [st, r] = await Promise.all([osUpdatesApi.status(), osUpdatesApi.runs(50)]);
			status = st;
			runs = r.runs;
			fillForm(st.settings);
			if (st.running && !polling) startPolling(0);
		} catch (err) {
			toast.error('Failed to load OS updates', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	async function refresh() {
		refreshing = true;
		await load();
		refreshing = false;
	}

	async function loadRuns() {
		try {
			runs = (await osUpdatesApi.runs(50)).runs;
		} catch {
			// The history stays as it was; Refresh tries again.
		}
	}

	async function checkNow() {
		checking = true;
		try {
			status = await osUpdatesApi.check();
			const n = CLASSES.reduce((sum, c) => sum + status!.pending[c.key].length, 0);
			toast.success('Check finished', {
				description: n === 0 ? 'The server is up to date.' : `${n} update${n === 1 ? '' : 's'} found.`
			});
		} catch (err) {
			toast.error('The check failed', { description: err instanceof Error ? err.message : 'Unknown error' });
		} finally {
			checking = false;
		}
	}

	async function apply(includeWindow: boolean) {
		try {
			await osUpdatesApi.apply(includeWindow);
			toast.success('Updates started', {
				description: 'This page follows the run and shows the result in the history.'
			});
			startPolling(15000);
		} catch (err) {
			toast.error('Could not start the updates', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
			throw err;
		}
	}

	/** Poll the status every 5 s while a run is going (and at least `minMs` from now). */
	function startPolling(minMs: number) {
		if (pollTimer) clearTimeout(pollTimer);
		pollUntil = Date.now() + minMs;
		// Only announce the result of a run started from this page.
		announce = minMs > 0;
		polling = true;
		pollTimer = setTimeout(poll, 5000);
	}

	async function poll() {
		try {
			status = await osUpdatesApi.status();
		} catch {
			// The panel itself may restart during an update: keep trying.
		}
		if ((status && status.running) || Date.now() < pollUntil) {
			pollTimer = setTimeout(poll, 5000);
			return;
		}
		polling = false;
		pollTimer = null;
		await loadRuns();
		if (announce && status?.last_applied) {
			toast.info('Update run finished', { description: status.last_applied.summary ?? undefined });
		}
	}

	// ── Settings ────────────────────────────────────────────────────────

	const minutesOk = $derived(
		Number.isInteger(Number(form.window_minutes)) && Number(form.window_minutes) >= 30 && Number(form.window_minutes) <= 480
	);
	const timeOk = $derived(/^\d{2}:\d{2}$/.test(form.window_start));

	const changes = $derived.by(() => {
		const out: Partial<OsUpdateSettings> = {};
		if (!saved) return out;
		if (form.window_start !== saved.window_start) out.window_start = form.window_start;
		if (Number(form.window_minutes) !== saved.window_minutes) out.window_minutes = Number(form.window_minutes);
		if (form.automatic_enabled !== saved.automatic_enabled) out.automatic_enabled = form.automatic_enabled;
		if (form.window_enabled !== saved.window_enabled) out.window_enabled = form.window_enabled;
		if (form.ask_first_notify !== saved.ask_first_notify) out.ask_first_notify = form.ask_first_notify;
		if (form.reboot_policy !== saved.reboot_policy) out.reboot_policy = form.reboot_policy;
		if (form.digest !== saved.digest) out.digest = form.digest;
		return out;
	});
	const dirty = $derived(Object.keys(changes).length > 0);

	async function saveSettings() {
		saving = true;
		saveError = null;
		try {
			const s = await osUpdatesApi.saveSettings(changes);
			fillForm(s);
			toast.success('Settings saved');
			try {
				status = await osUpdatesApi.status();
			} catch {
				// The window shown updates on the next refresh.
			}
		} catch (err) {
			saveError = err instanceof Error ? err.message : 'Unknown error';
			toast.error('Could not save the settings', { description: saveError });
		} finally {
			saving = false;
		}
	}

	// ── History ─────────────────────────────────────────────────────────

	async function openRun(run: OsUpdateRun) {
		detail = null;
		detailOpen = true;
		detailLoading = true;
		try {
			detail = await osUpdatesApi.run(run.id);
		} catch (err) {
			toast.error('Could not load the run', { description: err instanceof Error ? err.message : 'Unknown error' });
			detailOpen = false;
		} finally {
			detailLoading = false;
		}
	}

	function formatDate(iso: string | null): string {
		return iso ? new Date(iso).toLocaleString() : 'never';
	}

	const STATUS_LABEL: Record<OsUpdateRunStatus, string> = {
		running: 'Running',
		applied: 'Applied',
		failed: 'Failed',
		rolled_back: 'Rolled back',
		rollback_failed: 'Rollback failed',
		skipped: 'Skipped'
	};

	function statusClass(s: OsUpdateRunStatus): string {
		switch (s) {
			case 'applied':
				return 'border-transparent bg-emerald-500/15 text-emerald-700 dark:text-emerald-400';
			case 'rolled_back':
				return 'border-transparent bg-amber-500/15 text-amber-700 dark:text-amber-400';
			case 'failed':
			case 'rollback_failed':
				return 'border-transparent bg-red-500/15 text-red-700 dark:text-red-400';
			case 'running':
				return 'border-transparent bg-blue-500/15 text-blue-700 dark:text-blue-400';
			default:
				return '';
		}
	}

	function triggerLabel(t: string): string {
		return t === 'automatic' ? 'Automatic' : t === 'window' ? 'Window' : t === 'manual' ? 'Manual' : t;
	}

	function classLabel(c: string): string {
		return c === 'automatic' ? 'Automatic' : c === 'window' ? 'Maintenance window' : c;
	}

	const running = $derived(!!status?.running || polling);
	const automaticCount = $derived(status?.pending.automatic.length ?? 0);
	const windowCount = $derived(status?.pending.window.length ?? 0);
	const rebootLabel = $derived(REBOOT_POLICIES.find((p) => p.value === form.reboot_policy)?.label ?? '');
	const digestLabel = $derived(DIGESTS.find((d) => d.value === form.digest)?.label ?? '');
</script>

<svelte:head>
	<title>OS Updates - Amira Solo</title>
</svelte:head>

{#snippet packageTable(items: ClassifiedUpdate[])}
	<div class="overflow-x-auto">
		<Table.Root>
			<Table.Header>
				<Table.Row>
					<Table.Head>Package</Table.Head>
					<Table.Head>Installed → new</Table.Head>
					<Table.Head>From</Table.Head>
					<Table.Head>Why</Table.Head>
				</Table.Row>
			</Table.Header>
			<Table.Body>
				{#each items as u (u.name)}
					<Table.Row>
						<Table.Cell class="align-top">
							<span class="font-medium">{u.name}</span>
							<div class="mt-1 flex flex-wrap gap-1">
								{#if u.security}
									<Badge variant="outline" class="border-transparent bg-emerald-500/15 text-emerald-700 dark:text-emerald-400">
										Security
									</Badge>
								{/if}
								{#if u.needs_reboot}
									<Badge variant="outline" class="border-transparent bg-amber-500/15 text-amber-700 dark:text-amber-400">
										Needs reboot
									</Badge>
								{/if}
								{#if u.new_dependency}
									<Badge variant="outline">New package</Badge>
								{/if}
							</div>
						</Table.Cell>
						<Table.Cell class="align-top font-mono text-xs leading-5">
							{u.installed ?? 'not installed'} → {u.candidate}
						</Table.Cell>
						<Table.Cell class="align-top text-xs text-muted-foreground">{u.origin}</Table.Cell>
						<Table.Cell class="align-top text-sm">{u.reason}</Table.Cell>
					</Table.Row>
				{/each}
			</Table.Body>
		</Table.Root>
	</div>
{/snippet}

{#snippet snapshotView(label: string, s: OsUpdateSnapshot | null)}
	<div class="space-y-2 rounded-md border p-3 text-sm">
		<p class="font-medium">{label}</p>
		{#if !s}
			<p class="text-muted-foreground">Not recorded.</p>
		{:else}
			{@const bad = s.sites.filter((x) => x.code === 0 || x.code >= 500)}
			<dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
				<dt class="text-muted-foreground">Sites</dt>
				<dd>{s.sites.length - bad.length} of {s.sites.length} OK</dd>
				<dt class="text-muted-foreground">Containers running</dt>
				<dd>{s.containers_running ?? 'n/a'}</dd>
				<dt class="text-muted-foreground">Failed services</dt>
				<dd>{s.failed_units.length === 0 ? 'None' : s.failed_units.join(', ')}</dd>
				<dt class="text-muted-foreground">Panel</dt>
				<dd>{s.panel_ok ? 'OK' : 'Not answering'}</dd>
				<dt class="text-muted-foreground">Mail ports</dt>
				<dd>
					{#if s.mail_ports.length === 0}
						n/a
					{:else}
						{#each s.mail_ports as p, i (p.port)}{i > 0 ? ', ' : ''}<span
								class={p.open ? '' : 'text-destructive'}>{p.port} {p.open ? 'open' : 'closed'}</span
							>{/each}
					{/if}
				</dd>
			</dl>
			{#if bad.length > 0}
				<ul class="space-y-0.5 text-xs text-destructive">
					{#each bad as site (site.domain)}
						<li>{site.domain}: {site.code === 0 ? 'no answer' : `HTTP ${site.code}`}</li>
					{/each}
				</ul>
			{/if}
		{/if}
	</div>
{/snippet}

<div class="space-y-6">
	<PageHeader
		title="OS Updates"
		description="Keeps the server's software patched. Safe security fixes go in by themselves; bigger updates wait for a quiet maintenance window."
	>
		{#snippet actions()}
			<Button variant="outline" onclick={refresh} disabled={refreshing}>
				<RefreshCw class="mr-2 h-4 w-4 {refreshing ? 'animate-spin' : ''}" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	{#if loading}
		<div class="grid gap-4 md:grid-cols-2">
			<Skeleton class="h-56" />
			<Skeleton class="h-56" />
		</div>
	{:else if status}
		{#if status.last_check_error}
			<Alert.Root variant="destructive" data-testid="updates-check-error">
				<AlertTriangle class="h-4 w-4" />
				<Alert.Title>The last check failed</Alert.Title>
				<Alert.Description>{status.last_check_error}</Alert.Description>
			</Alert.Root>
		{/if}
		{#if status.reboot_pending}
			<Alert.Root data-testid="updates-reboot-pending">
				<Power class="h-4 w-4" />
				<Alert.Title>A reboot is needed</Alert.Title>
				<Alert.Description>
					{status.reboot_reason ?? 'Installed updates take effect after a reboot.'}
					{#if status.reboot_pending_since}(since {formatDate(status.reboot_pending_since)}){/if}
					<a href="/admin/server" class="underline">Go to Reboot</a>
				</Alert.Description>
			</Alert.Root>
		{/if}

		<div class="grid gap-4 lg:grid-cols-2">
			<Card.Root>
				<Card.Header>
					<Card.Title>Status</Card.Title>
					<Card.Description>
						Last checked {formatDate(status.last_check_at)}. Server time {status.server_time} ({status.timezone}).
					</Card.Description>
				</Card.Header>
				<Card.Content class="space-y-4">
					<ul class="space-y-3" data-testid="updates-counts">
						{#each CLASSES as c (c.key)}
							<li class="flex items-start gap-3">
								<span class="min-w-8 rounded-md bg-muted px-2 py-0.5 text-center font-mono text-sm font-medium">
									{status.pending[c.key].length}
								</span>
								<div>
									<p class="text-sm font-medium">{c.title}</p>
									<p class="text-xs text-muted-foreground">{c.explain}</p>
								</div>
							</li>
						{/each}
					</ul>
					<dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 border-t pt-4 text-sm">
						<dt class="text-muted-foreground">Window</dt>
						<dd data-testid="updates-window">
							<span class="inline-flex items-center gap-1">
								<CalendarClock class="h-4 w-4" />
								{#if status.window.open}
									Window open now until {status.window.end}
								{:else}
									Next window: {status.window.start} – {status.window.end} (server time, {status.timezone})
								{/if}
							</span>
							{#if !status.settings.window_enabled}
								<span class="block text-xs text-muted-foreground">Window updates are turned off.</span>
							{:else if status.window.done_for_this_window}
								<span class="block text-xs text-muted-foreground">Already done for this window.</span>
							{/if}
						</dd>
						<dt class="text-muted-foreground">Running now</dt>
						<dd data-testid="updates-running">
							{#if status.running}
								<span class="inline-flex items-center gap-1 text-blue-600 dark:text-blue-400">
									<Loader2 class="h-4 w-4 animate-spin" />
									Installing {classLabel(status.running.class).toLowerCase()} updates since
									{formatDate(status.running.started_at)}
								</span>
							{:else if polling}
								<span class="inline-flex items-center gap-1 text-muted-foreground">
									<Loader2 class="h-4 w-4 animate-spin" />Starting…
								</span>
							{:else}
								<span class="text-muted-foreground">Nothing</span>
							{/if}
						</dd>
						{#if status.busy.length > 0}
							<dt class="text-muted-foreground">Window waits for</dt>
							<dd data-testid="updates-busy">
								<ul class="space-y-0.5">
									{#each status.busy as job, i (i)}
										<li>{job.name}</li>
									{/each}
								</ul>
							</dd>
						{/if}
						<dt class="text-muted-foreground">Kernel</dt>
						<dd class="font-mono text-xs leading-5">
							{status.kernel.running ?? 'unknown'}
							{#if status.kernel.newest_installed && status.kernel.newest_installed !== status.kernel.running}
								<span class="block">newest installed: {status.kernel.newest_installed}</span>
							{/if}
						</dd>
						<dt class="text-muted-foreground">Last applied</dt>
						<dd data-testid="updates-last-applied">
							{#if status.last_applied}
								<Badge variant="outline" class={statusClass(status.last_applied.status)}>
									{STATUS_LABEL[status.last_applied.status] ?? status.last_applied.status}
								</Badge>
								<span class="text-muted-foreground">{formatDate(status.last_applied.started_at)}</span>
								{#if status.last_applied.summary}
									<span class="block text-xs">{status.last_applied.summary}</span>
								{/if}
							{:else}
								<span class="text-muted-foreground">None yet</span>
							{/if}
						</dd>
					</dl>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header>
					<Card.Title>Update now</Card.Title>
					<Card.Description>The panel does this by itself; use these if you do not want to wait.</Card.Description>
				</Card.Header>
				<Card.Content class="space-y-5">
					<div class="space-y-2">
						<p class="text-sm font-medium">Check for updates</p>
						<p class="text-sm text-muted-foreground">
							Asks Ubuntu for the latest package lists. This can take a few minutes.
						</p>
						<Button variant="outline" onclick={checkNow} disabled={checking || running} data-testid="updates-check">
							{#if checking}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{:else}<Search class="mr-2 h-4 w-4" />{/if}
							{checking ? 'Checking…' : 'Check now'}
						</Button>
					</div>
					<div class="space-y-2 border-t pt-4">
						<p class="text-sm font-medium">Automatic updates</p>
						<p class="text-sm text-muted-foreground">
							Installs the {automaticCount} security patch{automaticCount === 1 ? '' : 'es'} now. Sites are checked
							before and after; a problem is rolled back.
						</p>
						<Button
							onclick={() => (applyAutoOpen = true)}
							disabled={running || checking || automaticCount === 0}
							data-testid="updates-apply"
						>
							<PackageCheck class="mr-2 h-4 w-4" />
							Apply automatic updates now
						</Button>
					</div>
					<div class="space-y-2 border-t pt-4">
						<p class="text-sm font-medium">Window updates too</p>
						<p class="text-sm text-destructive">
							Also installs the {windowCount} maintenance-window update{windowCount === 1 ? '' : 's'} now. Containers
							and databases restart, and a new kernel needs a reboot.
						</p>
						<Button
							variant="destructive"
							onclick={() => (applyWindowOpen = true)}
							disabled={running || checking || automaticCount + windowCount === 0}
							data-testid="updates-apply-window"
						>
							<AlertTriangle class="mr-2 h-4 w-4" />
							Apply window updates now too
						</Button>
					</div>
				</Card.Content>
			</Card.Root>
		</div>

		<Card.Root>
			<Card.Header>
				<Card.Title>Waiting updates</Card.Title>
				<Card.Description>What the last check found, sorted by how the panel handles it.</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-3">
				{#each CLASSES as c (c.key)}
					{@const items = status.pending[c.key]}
					<Collapsible.Root open={c.key === 'automatic' && items.length > 0}>
						<Collapsible.Trigger
							class="flex w-full items-center justify-between rounded-md border px-3 py-2 text-left text-sm hover:bg-muted/50"
							data-testid="updates-section-{c.key}"
						>
							<span>
								<span class="font-medium">{c.title}</span>
								<span class="text-muted-foreground">({items.length})</span>
							</span>
							<ChevronDown class="h-4 w-4 shrink-0" />
						</Collapsible.Trigger>
						<Collapsible.Content class="pt-2">
							{#if items.length === 0}
								<p class="px-3 text-sm text-muted-foreground">Nothing waiting.</p>
							{:else}
								{@render packageTable(items)}
							{/if}
						</Collapsible.Content>
					</Collapsible.Root>
				{/each}
				{#if status.pending.new_dependencies.length > 0}
					<p class="text-xs text-muted-foreground">
						New packages these updates bring in: {status.pending.new_dependencies.join(', ')}
					</p>
				{/if}
				{#if status.pending.held_back.length > 0}
					<p class="text-xs text-muted-foreground" data-testid="updates-held-back">
						{status.pending.held_back.length} package{status.pending.held_back.length === 1 ? '' : 's'} held back by
						Ubuntu (phased) or by apt: {status.pending.held_back.join(', ')}
					</p>
				{/if}
				{#if status.pending.removals_skipped.length > 0}
					<p class="text-xs text-amber-600" data-testid="updates-removals-skipped">
						The full upgrade would remove these; the panel never removes packages: {status.pending.removals_skipped.join(
							', '
						)}
					</p>
				{/if}
			</Card.Content>
		</Card.Root>

		<Card.Root>
			<Card.Header>
				<Card.Title>Settings</Card.Title>
				<Card.Description>
					Times are server time ({status.timezone}). Backups start at 01:00 by default; the window starts at 04:00 so
					each day starts backed up and patched.
				</Card.Description>
			</Card.Header>
			<Card.Content class="grid gap-6 md:grid-cols-2">
				<div class="space-y-4">
					<div class="flex items-center justify-between gap-4">
						<div>
							<Label for="upd-auto">Install security patches automatically</Label>
							<p class="text-xs text-muted-foreground">The "Automatic" class, as soon as it is found.</p>
						</div>
						<Switch id="upd-auto" bind:checked={form.automatic_enabled} disabled={saving} />
					</div>
					<div class="flex items-center justify-between gap-4">
						<div>
							<Label for="upd-window">Install window updates in the maintenance window</Label>
							<p class="text-xs text-muted-foreground">Docker, databases, kernel and other updates.</p>
						</div>
						<Switch id="upd-window" bind:checked={form.window_enabled} disabled={saving} />
					</div>
					<div class="flex items-center justify-between gap-4">
						<div>
							<Label for="upd-ask">Tell me about "Ask first" updates</Label>
							<p class="text-xs text-muted-foreground">You install those yourself.</p>
						</div>
						<Switch id="upd-ask" bind:checked={form.ask_first_notify} disabled={saving} />
					</div>
				</div>
				<div class="space-y-4">
					<div class="flex flex-wrap items-end gap-3">
						<div class="space-y-1">
							<Label for="upd-start">Window starts</Label>
							<Input
								id="upd-start"
								type="time"
								class="w-36"
								bind:value={form.window_start}
								disabled={saving}
								data-testid="updates-window-start"
							/>
						</div>
						<div class="space-y-1">
							<Label for="upd-length">Length (minutes)</Label>
							<Input
								id="upd-length"
								type="number"
								min="30"
								max="480"
								step="15"
								class="w-36"
								bind:value={form.window_minutes}
								disabled={saving}
								data-testid="updates-window-minutes"
							/>
						</div>
					</div>
					{#if !minutesOk}
						<p class="text-sm text-amber-600">The window must be 30 to 480 minutes long.</p>
					{/if}
					<div class="space-y-1">
						<Label for="upd-reboot">Reboot</Label>
						<Select.Root
							type="single"
							value={form.reboot_policy}
							onValueChange={(v) => {
								const p = REBOOT_POLICIES.find((x) => x.value === v);
								if (p) form.reboot_policy = p.value;
							}}
							disabled={saving}
						>
							<Select.Trigger id="upd-reboot" class="h-auto w-full text-left whitespace-normal">
								{rebootLabel}
							</Select.Trigger>
							<Select.Content>
								{#each REBOOT_POLICIES as p (p.value)}
									<Select.Item value={p.value}>{p.label}</Select.Item>
								{/each}
							</Select.Content>
						</Select.Root>
					</div>
					<div class="space-y-1">
						<Label for="upd-digest">Summary email</Label>
						<Select.Root
							type="single"
							value={form.digest}
							onValueChange={(v) => {
								const d = DIGESTS.find((x) => x.value === v);
								if (d) form.digest = d.value;
							}}
							disabled={saving}
						>
							<Select.Trigger id="upd-digest" class="w-40">{digestLabel}</Select.Trigger>
							<Select.Content>
								{#each DIGESTS as d (d.value)}
									<Select.Item value={d.value}>{d.label}</Select.Item>
								{/each}
							</Select.Content>
						</Select.Root>
					</div>
					{#if saveError}
						<Alert.Root variant="destructive" data-testid="updates-settings-error">
							<AlertTriangle class="h-4 w-4" />
							<Alert.Title>Not saved</Alert.Title>
							<Alert.Description>{saveError}</Alert.Description>
						</Alert.Root>
					{/if}
					<Button
						onclick={saveSettings}
						disabled={saving || !dirty || !minutesOk || !timeOk}
						data-testid="updates-settings-save"
					>
						{#if saving}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{:else}<Save class="mr-2 h-4 w-4" />{/if}
						Save
					</Button>
				</div>
			</Card.Content>
		</Card.Root>

		<Card.Root>
			<Card.Header>
				<Card.Title>History</Card.Title>
				<Card.Description>Every update run. Click a row for the details.</Card.Description>
			</Card.Header>
			<Card.Content>
				{#if runs.length === 0}
					<p class="text-sm text-muted-foreground">No update runs yet.</p>
				{:else}
					<div class="overflow-x-auto">
						<Table.Root data-testid="updates-history">
							<Table.Header>
								<Table.Row>
									<Table.Head>Started</Table.Head>
									<Table.Head>Trigger</Table.Head>
									<Table.Head>Class</Table.Head>
									<Table.Head>Status</Table.Head>
									<Table.Head class="text-right">Packages</Table.Head>
									<Table.Head>Summary</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each runs as run (run.id)}
									<Table.Row
										class="cursor-pointer"
										tabindex={0}
										role="button"
										onclick={() => openRun(run)}
										onkeydown={(e: KeyboardEvent) => {
											if (e.key === 'Enter' || e.key === ' ') {
												e.preventDefault();
												openRun(run);
											}
										}}
									>
										<Table.Cell class="whitespace-nowrap">{formatDate(run.started_at)}</Table.Cell>
										<Table.Cell>{triggerLabel(run.trigger)}</Table.Cell>
										<Table.Cell>{classLabel(run.update_class)}</Table.Cell>
										<Table.Cell>
											<Badge variant="outline" class={statusClass(run.status)}>
												{STATUS_LABEL[run.status] ?? run.status}
											</Badge>
										</Table.Cell>
										<Table.Cell class="text-right">{run.packages.length}</Table.Cell>
										<Table.Cell class="max-w-md truncate text-sm text-muted-foreground">
											{run.summary ?? run.error ?? ''}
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

<ConfirmDialog
	bind:open={applyAutoOpen}
	title="Apply automatic updates now?"
	description="Installs the waiting security patches now. Sites, mail and the panel are checked before and after; if something breaks, the panel rolls the update back."
	confirmLabel="Apply now"
	onConfirm={() => apply(false)}
/>

<ConfirmDialog
	bind:open={applyWindowOpen}
	title="Apply window updates now too?"
	description="Installs the security patches and the maintenance-window updates now, outside the window. Docker containers and database servers restart, so sites can be slow or offline for a short time. A new kernel needs a reboot before it is used."
	confirmLabel="Apply everything now"
	onConfirm={() => apply(true)}
>
	{#if status && status.busy.length > 0}
		<div class="space-y-1 rounded-md border border-amber-500/50 p-3 text-sm">
			<p class="font-medium">Running now; window updates wait for these to finish:</p>
			<ul class="list-disc pl-5">
				{#each status.busy as job, i (i)}
					<li>{job.name}</li>
				{/each}
			</ul>
		</div>
	{/if}
</ConfirmDialog>

<Dialog.Root bind:open={detailOpen}>
	<Dialog.Content class="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
		<Dialog.Header>
			<Dialog.Title>Update run{detail ? ` #${detail.run.id}` : ''}</Dialog.Title>
			{#if detail}
				<Dialog.Description>
					{triggerLabel(detail.run.trigger)}, {classLabel(detail.run.update_class).toLowerCase()} —
					{formatDate(detail.run.started_at)}{detail.run.finished_at
						? ` to ${formatDate(detail.run.finished_at)}`
						: ''}
				</Dialog.Description>
			{/if}
		</Dialog.Header>
		{#if detailLoading}
			<Skeleton class="h-48" />
		{:else if detail}
			{@const r = detail.run}
			<div class="space-y-4 text-sm" data-testid="updates-run-detail">
				<div class="flex flex-wrap items-center gap-2">
					<Badge variant="outline" class={statusClass(r.status)}>{STATUS_LABEL[r.status] ?? r.status}</Badge>
					{#if r.reboot_required}
						<Badge variant="outline" class="border-transparent bg-amber-500/15 text-amber-700 dark:text-amber-400">
							Needs reboot
						</Badge>
					{/if}
					{#if r.summary}<span>{r.summary}</span>{/if}
				</div>
				{#if r.error}
					<Alert.Root variant="destructive">
						<AlertTriangle class="h-4 w-4" />
						<Alert.Title>Error</Alert.Title>
						<Alert.Description>{r.error}</Alert.Description>
					</Alert.Root>
				{/if}

				<div class="space-y-1">
					<p class="font-medium">Packages ({r.packages.length})</p>
					{#if r.packages.length === 0}
						<p class="text-muted-foreground">None.</p>
					{:else}
						<ul class="max-h-48 space-y-0.5 overflow-y-auto rounded-md border p-2 font-mono text-xs">
							{#each r.packages as p, i (i)}
								<li>{p.name}: {p.from ?? 'new'} → {p.to}</li>
							{/each}
						</ul>
					{/if}
				</div>

				{#if r.regressions.length > 0}
					<div class="space-y-1">
						<p class="font-medium">Problems found after the update</p>
						<ul class="list-disc pl-5 text-destructive">
							{#each r.regressions as g, i (i)}
								<li>{g.kind}: {g.detail}</li>
							{/each}
						</ul>
					</div>
				{/if}

				{#if r.rollback}
					<div class="space-y-1">
						<p class="font-medium">Rollback</p>
						<p class="whitespace-pre-wrap">{r.rollback}</p>
					</div>
				{/if}

				<div class="grid gap-3 md:grid-cols-2">
					{@render snapshotView('Before', detail.before_check)}
					{@render snapshotView('After', detail.after_check)}
				</div>

				{#if detail.output}
					<div class="space-y-1">
						<p class="font-medium">Output</p>
						<pre class="max-h-80 overflow-auto rounded-md bg-muted p-3 font-mono text-xs whitespace-pre-wrap">{detail.output}</pre>
					</div>
				{/if}
			</div>
		{/if}
	</Dialog.Content>
</Dialog.Root>
