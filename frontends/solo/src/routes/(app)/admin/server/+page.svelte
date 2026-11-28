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
	import { Checkbox } from '$lib/components/ui/checkbox';
	import * as Select from '$lib/components/ui/select';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Alert from '$lib/components/ui/alert';
	import {
		serverApi,
		panelAnswers,
		isJobsRunning,
		type RebootStatus,
		type RebootSchedule,
		type RebootMode,
		type Repeat,
		type Weekday,
		type BackupWindow
	} from '$lib/api/server';
	import { Power, RefreshCw, Loader2, AlertTriangle, CalendarClock, CheckCircle2, Save } from '@lucide/svelte';

	const WEEKDAYS: { value: Weekday; label: string }[] = [
		{ value: 'mon', label: 'Monday' },
		{ value: 'tue', label: 'Tuesday' },
		{ value: 'wed', label: 'Wednesday' },
		{ value: 'thu', label: 'Thursday' },
		{ value: 'fri', label: 'Friday' },
		{ value: 'sat', label: 'Saturday' },
		{ value: 'sun', label: 'Sunday' }
	];

	let status = $state<RebootStatus | null>(null);
	let schedule = $state<RebootSchedule | null>(null);
	let loading = $state(true);
	let refreshing = $state(false);

	let confirmOpen = $state(false);
	let action = $state<RebootMode>('graceful');
	let rebootAnyway = $state(false);

	// The scheduled reboot form (filled from the saved setting).
	let form = $state<{ enabled: boolean; time: string; repeat: Repeat; weekday: Weekday }>({
		enabled: false,
		time: '03:00',
		repeat: 'once',
		weekday: 'sun'
	});
	let saving = $state(false);
	let saveError = $state<string | null>(null);

	// After a reboot was started: wait until the panel answers again from a new boot.
	let restarting = $state<{ mode: string; bootBefore: string | null; since: number; sawDown: boolean } | null>(null);
	let waitedSeconds = $state(0);
	let stuck = $state(false);
	let pollTimer: ReturnType<typeof setTimeout> | null = null;

	onMount(() => {
		load();
	});
	onDestroy(() => {
		if (pollTimer) clearTimeout(pollTimer);
	});

	function fillForm(s: RebootSchedule) {
		form = { enabled: s.enabled, time: s.time, repeat: s.repeat, weekday: s.weekday ?? 'sun' };
	}

	async function load() {
		try {
			const [st, sc] = await Promise.all([serverApi.rebootStatus(), serverApi.rebootSchedule()]);
			status = st;
			schedule = sc;
			fillForm(sc);
		} catch (err) {
			toast.error('Failed to load the server status', {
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

	function formatDate(iso: string | null): string {
		return iso ? new Date(iso).toLocaleString() : 'unknown';
	}

	function formatUptime(seconds: number | null): string {
		if (seconds === null) return 'unknown';
		const d = Math.floor(seconds / 86400);
		const h = Math.floor((seconds % 86400) / 3600);
		const m = Math.floor((seconds % 3600) / 60);
		if (d > 0) return `${d} day${d === 1 ? '' : 's'}, ${h} hour${h === 1 ? '' : 's'}`;
		if (h > 0) return `${h} hour${h === 1 ? '' : 's'}, ${m} minute${m === 1 ? '' : 's'}`;
		return `${m} minute${m === 1 ? '' : 's'}`;
	}

	const runningJobs = $derived(status?.running_jobs ?? []);

	const dialog = $derived.by(() => {
		const delay = status?.delay_seconds ?? 5;
		if (action === 'force') {
			return {
				title: 'Forcefully reboot the server?',
				description: `In ${delay} seconds every service is killed instead of stopped (disks are still synced), then the server restarts. Unsaved data in databases and mail being delivered may be lost. Use this only when a graceful reboot did not work. Websites, mail and this panel are offline for a minute or two.`,
				label: 'Forceful reboot'
			};
		}
		return {
			title: 'Reboot the server?',
			description: `In ${delay} seconds every service stops cleanly, then the server restarts. Websites, mail and this panel are offline for a minute or two; this page waits and tells you when the server is back.`,
			label: 'Reboot now'
		};
	});

	async function ask(a: RebootMode) {
		action = a;
		rebootAnyway = false;
		// Fresh list of what the reboot would interrupt.
		try {
			status = await serverApi.rebootStatus();
		} catch {
			// The dialog still opens; the server checks again.
		}
		confirmOpen = true;
	}

	async function confirm() {
		if (!status) return;
		try {
			await serverApi.reboot(action, status.hostname, rebootAnyway);
			restarting = { mode: action, bootBefore: status.booted_at, since: Date.now(), sawDown: false };
			waitedSeconds = 0;
			stuck = false;
			pollTimer = setTimeout(poll, 3000);
		} catch (err) {
			if (isJobsRunning(err)) {
				// Something started meanwhile: show it in the dialog.
				try {
					status = await serverApi.rebootStatus();
				} catch {
					// keep the old list
				}
			}
			toast.error('Could not reboot the server', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
			throw err;
		}
	}

	async function poll() {
		const r = restarting;
		if (!r) return;
		waitedSeconds = Math.round((Date.now() - r.since) / 1000);
		const up = await panelAnswers();
		if (restarting !== r) return; // "Stop waiting" meanwhile
		if (!up) {
			r.sawDown = true;
		} else if (r.sawDown || waitedSeconds > 20) {
			try {
				const now = await serverApi.rebootStatus();
				if (restarting !== r) return;
				if (now.booted_at && now.booted_at !== r.bootBefore) {
					status = now;
					restarting = null;
					toast.success('Server is back', { description: `Up since ${formatDate(now.booted_at)}.` });
					load();
					return;
				}
			} catch {
				// Services are still starting (or the session is being renewed): keep waiting.
			}
		}
		// Up the whole time and still the same boot: the reboot did not start.
		// Down for a quarter of an hour: something needs a look in the console.
		stuck = (waitedSeconds > 120 && !r.sawDown) || waitedSeconds > 900;
		pollTimer = setTimeout(poll, 3000);
	}

	function stopWaiting() {
		if (pollTimer) clearTimeout(pollTimer);
		restarting = null;
		load();
	}

	// ── Scheduled reboot ────────────────────────────────────────────────

	function minutes(hhmm: string): number {
		const [h, m] = hhmm.split(':').map(Number);
		return h * 60 + m;
	}

	/** A daily backup whose window holds the chosen time (the server checks every kind on save). */
	function dailyClash(time: string, windows: BackupWindow[]): BackupWindow | undefined {
		if (!/^\d{1,2}:\d{2}$/.test(time)) return undefined;
		const t = minutes(time);
		return windows.find((w) => {
			if (w.frequency !== 'daily' || !w.checked_on_save) return false;
			if (w.always_busy) return true;
			const from = minutes(w.avoid_from);
			const to = minutes(w.avoid_to);
			return from <= to ? t >= from && t <= to : t >= from || t <= to;
		});
	}

	const clash = $derived(form.enabled && schedule ? dailyClash(form.time, schedule.backup_windows) : undefined);

	const dirty = $derived(
		!!schedule &&
			(form.enabled !== schedule.enabled ||
				(form.enabled &&
					(form.time !== schedule.time ||
						form.repeat !== schedule.repeat ||
						(form.repeat === 'weekly' && form.weekday !== schedule.weekday))))
	);

	async function saveSchedule() {
		saving = true;
		saveError = null;
		try {
			schedule = await serverApi.saveRebootSchedule({
				enabled: form.enabled,
				time: form.time,
				repeat: form.repeat,
				weekday: form.repeat === 'weekly' ? form.weekday : null
			});
			fillForm(schedule);
			toast.success(schedule.enabled ? 'Scheduled reboot saved' : 'Scheduled reboot is off', {
				description: schedule.next ? `Next reboot: ${schedule.next.at_server_time} (server time).` : undefined
			});
			status = await serverApi.rebootStatus();
		} catch (err) {
			saveError = err instanceof Error ? err.message : 'Unknown error';
			toast.error('Could not save the scheduled reboot', { description: saveError });
		} finally {
			saving = false;
		}
	}

	function weekdayLabel(w: Weekday | null): string {
		return WEEKDAYS.find((d) => d.value === w)?.label ?? '';
	}
</script>

<svelte:head>
	<title>Reboot - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Reboot"
		description="Restart the whole server. Websites, mail and the panel are offline for a minute or two while it restarts."
	>
		{#snippet actions()}
			<Button variant="outline" onclick={refresh} disabled={refreshing || !!restarting}>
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
	{:else if restarting}
		<Card.Root data-testid="reboot-restarting">
			<Card.Content class="flex flex-col items-center gap-3 py-12 text-center">
				<Loader2 class="h-10 w-10 animate-spin text-muted-foreground" />
				<p class="text-lg font-medium">Server is restarting…</p>
				<p class="max-w-md text-sm text-muted-foreground">
					{restarting.sawDown
						? 'The server is down. Waiting for it to answer again; this page continues by itself.'
						: 'Waiting for the server to go down and come back; this page continues by itself.'}
					({waitedSeconds} s)
				</p>
				{#if stuck}
					<Alert.Root variant="destructive" class="max-w-lg text-left">
						<AlertTriangle class="h-4 w-4" />
						<Alert.Title>
							{restarting.sawDown ? 'The server has not come back yet' : 'The server has not restarted'}
						</Alert.Title>
						<Alert.Description>
							{restarting.sawDown
								? 'Check the server in your provider’s console. It may be stuck in its boot screen or a disk check.'
								: 'The panel still answers from the same boot. If a graceful reboot hangs, try a forceful reboot.'}
						</Alert.Description>
					</Alert.Root>
					<Button variant="outline" onclick={stopWaiting}>Stop waiting</Button>
				{/if}
			</Card.Content>
		</Card.Root>
	{:else if status}
		<div class="grid gap-4 lg:grid-cols-2">
			<Card.Root>
				<Card.Header>
					<Card.Title>Status</Card.Title>
					<Card.Description>{status.hostname}</Card.Description>
				</Card.Header>
				<Card.Content>
					<dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
						<dt class="text-muted-foreground">Up since</dt>
						<dd>
							{formatDate(status.booted_at)}
							<span class="text-muted-foreground">({formatUptime(status.uptime_seconds)})</span>
						</dd>
						<dt class="text-muted-foreground">Running kernel</dt>
						<dd class="font-mono text-xs leading-5">{status.running_kernel || 'unknown'}</dd>
						<dt class="text-muted-foreground">Newest installed</dt>
						<dd class="flex flex-wrap items-center gap-2">
							<span class="font-mono text-xs leading-5">{status.newest_kernel ?? 'unknown'}</span>
							{#if status.newer_kernel_installed}
								<Badge variant="secondary">A reboot loads it</Badge>
							{/if}
						</dd>
						<dt class="text-muted-foreground">Reboot needed</dt>
						<dd>
							{#if status.reboot_required}
								<Badge variant="destructive" data-testid="reboot-required">Yes</Badge>
								<span class="text-muted-foreground">
									updates installed {status.reboot_required_since
										? formatDate(status.reboot_required_since)
										: 'recently'}
								</span>
							{:else}
								<span class="inline-flex items-center gap-1">
									<CheckCircle2 class="h-4 w-4 text-green-600" />No
								</span>
							{/if}
						</dd>
						<dt class="text-muted-foreground">Scheduled reboot</dt>
						<dd data-testid="reboot-scheduled">
							{#if status.scheduled}
								{status.scheduled.at_server_time}
								<span class="text-muted-foreground">(server time{status.scheduled.repeat === 'weekly' ? ', every week' : ''})</span>
								{#if status.scheduled.postponed_reason}
									<span class="block text-xs text-amber-600">{status.scheduled.postponed_reason}</span>
								{/if}
							{:else}
								<span class="text-muted-foreground">Off</span>
							{/if}
						</dd>
						<dt class="text-muted-foreground">Running now</dt>
						<dd data-testid="reboot-running-jobs">
							{#if runningJobs.length === 0}
								<span class="text-muted-foreground">Nothing a reboot would interrupt</span>
							{:else}
								<ul class="space-y-0.5">
									{#each runningJobs as job, i (i)}
										<li>{job.name}</li>
									{/each}
								</ul>
							{/if}
						</dd>
						<dt class="text-muted-foreground">Server time</dt>
						<dd>{status.server_time} <span class="text-muted-foreground">({status.server_timezone})</span></dd>
					</dl>
					{#if status.reboot_required_packages.length > 0}
						<p class="mt-3 text-xs text-muted-foreground">
							Waiting for the reboot: {status.reboot_required_packages.join(', ')}
						</p>
					{/if}
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header>
					<Card.Title>Reboot now</Card.Title>
					<Card.Description>You type the server's name to confirm.</Card.Description>
				</Card.Header>
				<Card.Content class="space-y-5">
					<div class="space-y-2">
						<p class="text-sm font-medium">Graceful reboot</p>
						<p class="text-sm text-muted-foreground">
							Every service stops cleanly, then the server restarts. Use this one normally.
						</p>
						<Button onclick={() => ask('graceful')} data-testid="reboot-graceful">
							<Power class="mr-2 h-4 w-4" />
							Graceful reboot
						</Button>
					</div>
					<div class="space-y-2 border-t pt-4">
						<p class="text-sm font-medium">Forceful reboot</p>
						<p class="text-sm text-destructive">
							Services are killed instead of stopped. Unsaved data in databases and mail being delivered may be
							lost. Use it only if a graceful reboot did not work.
						</p>
						<Button variant="destructive" onclick={() => ask('force')} data-testid="reboot-force">
							<AlertTriangle class="mr-2 h-4 w-4" />
							Forceful reboot
						</Button>
					</div>
				</Card.Content>
			</Card.Root>

			{#if schedule}
				<Card.Root class="lg:col-span-2">
					<Card.Header>
						<Card.Title>Scheduled reboot</Card.Title>
						<Card.Description>
							A graceful reboot at a quiet hour, in server time ({schedule.server_timezone}). It must not fall in a
							backup window. If a backup, restore, cPanel import or upgrade is running when it is due, it waits (up to
							{schedule.postpone_max_minutes / 60} hours) and is skipped if it is still running then.
						</Card.Description>
					</Card.Header>
					<Card.Content class="grid gap-6 md:grid-cols-2">
						<div class="space-y-4">
							<div class="flex items-center justify-between gap-4">
								<Label for="reboot-enabled">Enable scheduled reboot</Label>
								<Switch
									id="reboot-enabled"
									bind:checked={form.enabled}
									disabled={saving}
									data-testid="reboot-schedule-enabled"
								/>
							</div>
							<div class="flex flex-wrap items-end gap-3">
								<div class="space-y-1">
									<Label for="reboot-at">Time</Label>
									<Input
										id="reboot-at"
										type="time"
										class="w-36"
										bind:value={form.time}
										disabled={saving || !form.enabled}
										data-testid="reboot-at"
									/>
								</div>
								<div class="space-y-1">
									<Label for="reboot-repeat">Repeat</Label>
									<Select.Root
										type="single"
										value={form.repeat}
										onValueChange={(v) => (form.repeat = v === 'weekly' ? 'weekly' : 'once')}
										disabled={saving || !form.enabled}
									>
										<Select.Trigger id="reboot-repeat" class="w-36" data-testid="reboot-repeat">
											{form.repeat === 'weekly' ? 'Weekly' : 'Once'}
										</Select.Trigger>
										<Select.Content>
											<Select.Item value="once">Once</Select.Item>
											<Select.Item value="weekly">Weekly</Select.Item>
										</Select.Content>
									</Select.Root>
								</div>
								{#if form.repeat === 'weekly'}
									<div class="space-y-1">
										<Label for="reboot-weekday">On</Label>
										<Select.Root
											type="single"
											value={form.weekday}
											onValueChange={(v) => {
												const d = WEEKDAYS.find((x) => x.value === v);
												if (d) form.weekday = d.value;
											}}
											disabled={saving || !form.enabled}
										>
											<Select.Trigger id="reboot-weekday" class="w-40" data-testid="reboot-weekday">
												{weekdayLabel(form.weekday)}
											</Select.Trigger>
											<Select.Content>
												{#each WEEKDAYS as d (d.value)}
													<Select.Item value={d.value}>{d.label}</Select.Item>
												{/each}
											</Select.Content>
										</Select.Root>
									</div>
								{/if}
								<Button onclick={saveSchedule} disabled={saving || !dirty || !form.time} data-testid="reboot-schedule-save">
									{#if saving}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{:else}<Save class="mr-2 h-4 w-4" />{/if}
									Save
								</Button>
							</div>
							{#if form.enabled}
								<p class="text-xs text-muted-foreground">
									{form.repeat === 'weekly'
										? `Every ${weekdayLabel(form.weekday)} at ${form.time}.`
										: `Once, the next time it is ${form.time}; then it turns itself off.`}
								</p>
							{/if}
							{#if clash}
								<p class="text-sm text-amber-600" data-testid="reboot-schedule-clash">
									{form.time} is inside the window of "{clash.name}" ({clash.avoid_from}–{clash.avoid_to}). Choose a
									time outside it.
								</p>
							{/if}
							{#if saveError}
								<Alert.Root variant="destructive" data-testid="reboot-schedule-error">
									<AlertTriangle class="h-4 w-4" />
									<Alert.Title>Not saved</Alert.Title>
									<Alert.Description>{saveError}</Alert.Description>
								</Alert.Root>
							{/if}

							<dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 border-t pt-4 text-sm">
								<dt class="text-muted-foreground">Next reboot</dt>
								<dd data-testid="reboot-schedule-next">
									{#if schedule.next}
										<span class="inline-flex items-center gap-1">
											<CalendarClock class="h-4 w-4" />{schedule.next.at_server_time} (server time)
										</span>
										{#if schedule.next.postponed_reason}
											<span class="block text-xs text-amber-600">{schedule.next.postponed_reason}</span>
										{/if}
									{:else}
										<span class="text-muted-foreground">Off</span>
									{/if}
								</dd>
								<dt class="text-muted-foreground">Last scheduled reboot</dt>
								<dd data-testid="reboot-schedule-last">
									{#if schedule.last_run}
										{#if schedule.last_run.result === 'ran'}
											<Badge variant="secondary">Ran</Badge>
										{:else if schedule.last_run.result === 'skipped'}
											<Badge variant="outline">Skipped</Badge>
										{:else}
											<Badge variant="destructive">Failed</Badge>
										{/if}
										<span class="text-muted-foreground">{schedule.last_run.slot_server_time ?? ''}</span>
										{#if schedule.last_run.reason}
											<span class="block text-xs text-muted-foreground">{schedule.last_run.reason}</span>
										{/if}
									{:else}
										<span class="text-muted-foreground">None yet</span>
									{/if}
								</dd>
							</dl>
						</div>

						<div class="space-y-2">
							<p class="text-sm font-medium">Backup windows</p>
							<p class="text-xs text-muted-foreground">
								Each backup's start, how long it recently took, and {schedule.margin_minutes} minutes on each side.
								Pick a time outside these.
							</p>
							{#if schedule.backup_windows.length === 0}
								<p class="text-sm text-muted-foreground">No backup schedules.</p>
							{:else}
								<ul class="max-h-72 space-y-1 overflow-y-auto text-sm" data-testid="reboot-backup-windows">
									{#each schedule.backup_windows as w, i (i)}
										<li class="flex flex-wrap items-baseline justify-between gap-x-3 border-b py-1 last:border-0">
											<span>
												{w.name}
												<span class="text-xs text-muted-foreground">
													{w.starts}, {w.from_history ? `up to ${w.expected_minutes} min` : `about ${w.expected_minutes} min (no run yet)`}
												</span>
											</span>
											<span class="font-mono text-xs">
												{#if !w.checked_on_save}
													every hour — the reboot waits for it
												{:else if w.always_busy}
													no free time
												{:else}
													{w.avoid_from}–{w.avoid_to}
												{/if}
											</span>
										</li>
									{/each}
								</ul>
							{/if}
						</div>
					</Card.Content>
				</Card.Root>
			{/if}
		</div>
	{/if}
</div>

<ConfirmDialog
	bind:open={confirmOpen}
	title={dialog.title}
	description={dialog.description}
	confirmLabel={dialog.label}
	confirmPhrase={status?.hostname}
	confirmDisabled={runningJobs.length > 0 && !rebootAnyway}
	onConfirm={confirm}
>
	{#if runningJobs.length > 0}
		<div class="space-y-2 rounded-md border border-amber-500/50 p-3 text-sm" data-testid="reboot-confirm-running">
			<p class="font-medium">Still running — a reboot interrupts it:</p>
			<ul class="list-disc pl-5">
				{#each runningJobs as job, i (i)}
					<li>{job.name}</li>
				{/each}
			</ul>
			<div class="flex items-center gap-2">
				<Checkbox
					id="reboot-anyway"
					checked={rebootAnyway}
					onCheckedChange={(v) => (rebootAnyway = v === true)}
					data-testid="reboot-anyway"
				/>
				<Label for="reboot-anyway">Reboot anyway</Label>
			</div>
		</div>
	{/if}
</ConfirmDialog>
