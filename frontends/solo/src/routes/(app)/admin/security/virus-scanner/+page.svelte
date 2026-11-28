<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { securityApi } from '$lib/api/security';
	import { pollJob, scanJobsApi } from '$lib/api/scan-jobs';
	import type { VirusScan, QuarantinedFile, ScanSchedule, ScanHistoryResponse, ClamavStatus } from '$lib/types';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Switch } from '$lib/components/ui/switch';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Tabs from '$lib/components/ui/tabs';
	import * as Select from '$lib/components/ui/select';
	import {
		Bug,
		Search,
		RefreshCw,
		Plus,
		Trash2,
		RotateCcw,
		ShieldCheck,
		AlertTriangle,
		Clock,
		Archive,
		Download,
		Power,
		PowerOff,
		MemoryStick
	} from '@lucide/svelte';

	// ── State ──────────────────────────────────────────────────────────
	let loading = $state(true);
	let activeTab = $state('scan');

	// ClamAV Status
	let clamavStatus = $state<ClamavStatus | null>(null);
	let clamavInstalling = $state(false);
	let clamavTogglingDaemon = $state(false);

	// Scan Now
	let scanPath = $state('/home/');
	let quarantineOnScan = $state(false);
	let scanning = $state(false);
	let scanResult = $state<VirusScan | null>(null);

	// History
	let historyLoading = $state(false);
	let history = $state<VirusScan[]>([]);
	let historyTotal = $state(0);
	let historyPage = $state(1);

	// Quarantine
	let quarantineLoading = $state(false);
	let quarantinedFiles = $state<QuarantinedFile[]>([]);

	// Schedules
	let schedulesLoading = $state(false);
	let schedules = $state<ScanSchedule[]>([]);
	let scheduleDialogOpen = $state(false);
	let editingSchedule = $state<ScanSchedule | null>(null);
	let scheduleForm = $state({ scan_path: '/home/', frequency: 'daily', quarantine_on_detect: true });
	let savingSchedule = $state(false);
	let deleteScheduleOpen = $state(false);
	let deletingScheduleId = $state<number | null>(null);

	// Quarantine action
	let quarantineActionOpen = $state(false);
	let quarantineActionId = $state<number | null>(null);
	let quarantineActionType = $state('');

	// ── Data Loading ───────────────────────────────────────────────────
	async function loadClamavStatus() {
		try {
			clamavStatus = await securityApi.clamavStatus();
		} catch {
			// If endpoint not available, assume not installed
			clamavStatus = null;
		}
	}

	async function loadAll() {
		loading = true;
		try {
			await Promise.all([loadClamavStatus(), loadHistory(), loadQuarantine(), loadSchedules()]);
		} finally {
			loading = false;
		}
	}

	async function handleClamavInstall() {
		clamavInstalling = true;
		try {
			const res = await securityApi.clamavInstall();
			toast.success(res.message);
			await loadClamavStatus();
		} catch (err) {
			toast.error('Failed to install ClamAV', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			clamavInstalling = false;
		}
	}

	async function handleToggleDaemon() {
		if (!clamavStatus) return;
		clamavTogglingDaemon = true;
		try {
			if (clamavStatus.daemon_running) {
				const res = await securityApi.clamavDisableDaemon();
				toast.success(res.message);
			} else {
				const res = await securityApi.clamavEnableDaemon();
				toast.success(res.message);
			}
			await loadClamavStatus();
		} catch (err) {
			toast.error('Failed to toggle ClamAV daemon', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			clamavTogglingDaemon = false;
		}
	}

	async function loadHistory(quiet = false) {
		if (!quiet) historyLoading = true;
		try {
			const res = await securityApi.scanHistory(historyPage, 20);
			history = res.scans;
			historyTotal = res.total;
		} catch (err) {
			toast.error('Failed to load scan history', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			historyLoading = false;
		}
	}

	async function loadQuarantine(quiet = false) {
		if (!quiet) quarantineLoading = true;
		try {
			quarantinedFiles = await securityApi.listQuarantine();
		} catch (err) {
			toast.error('Failed to load quarantine', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			quarantineLoading = false;
		}
	}

	async function loadSchedules() {
		schedulesLoading = true;
		try {
			schedules = await securityApi.listSchedules();
		} catch (err) {
			toast.error('Failed to load schedules', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			schedulesLoading = false;
		}
	}

	// Stops polling running scans when the page is left.
	const pageAlive = new AbortController();
	let watchingHistory = false;

	/** While any scan in the history is running, refresh history and quarantine. */
	async function watchRunningScans() {
		if (watchingHistory) return;
		watchingHistory = true;
		try {
			while (!pageAlive.signal.aborted && history.some((h) => h.status === 'running')) {
				await new Promise((r) => setTimeout(r, 5000));
				if (pageAlive.signal.aborted) break;
				await Promise.all([loadHistory(true), loadQuarantine(true)]);
			}
		} finally {
			watchingHistory = false;
		}
	}

	/** The newest scan, when it did not complete (shown as a notice). */
	let lastFailed = $derived(history[0]?.status === 'failed' ? history[0] : null);

	onMount(() => {
		loadAll().then(watchRunningScans);
		return () => pageAlive.abort();
	});

	// ── Scan Now ───────────────────────────────────────────────────────
	async function handleScan() {
		if (!scanPath.trim()) {
			toast.error('Directory path is required');
			return;
		}
		scanning = true;
		scanResult = null;
		try {
			// The scan runs in the background (it can take minutes); poll it.
			const started = await scanJobsApi.startVirusScan(scanPath.trim(), quarantineOnScan);
			scanResult = started;
			const done = await pollJob(() => scanJobsApi.getScan(started.id), {
				signal: pageAlive.signal,
				onUpdate: (s) => (scanResult = s)
			});
			if (!done) return;
			if (done.status === 'failed') {
				toast.error('Scan failed', { description: done.output?.split('\n')[0] ?? undefined });
			} else if (done.infected_files > 0) {
				const q = done.quarantined_files > 0 ? `, ${done.quarantined_files} quarantined` : '';
				toast.warning(`Scan complete: ${done.infected_files} infected file(s) found${q}`);
			} else {
				toast.success(`Scan complete: no threats found in ${done.scanned_files} file(s)`);
			}
			await Promise.all([loadHistory(true), loadQuarantine(true)]);
		} catch (err) {
			toast.error('Failed to run scan', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			scanning = false;
		}
	}

	// ── Quarantine Actions ─────────────────────────────────────────────
	function openQuarantineAction(id: number, action: string) {
		quarantineActionId = id;
		quarantineActionType = action;
		quarantineActionOpen = true;
	}

	async function handleQuarantineAction() {
		if (quarantineActionId === null) return;
		try {
			await securityApi.quarantineAction(quarantineActionId, quarantineActionType);
			toast.success(`File ${quarantineActionType}d successfully`);
			quarantineActionOpen = false;
			await loadQuarantine();
		} catch (err) {
			toast.error(`Failed to ${quarantineActionType} file`, {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	// ── Schedule CRUD ──────────────────────────────────────────────────
	function openAddSchedule() {
		editingSchedule = null;
		scheduleForm = { scan_path: '/home/', frequency: 'daily', quarantine_on_detect: true };
		scheduleDialogOpen = true;
	}

	function openEditSchedule(s: ScanSchedule) {
		editingSchedule = s;
		scheduleForm = {
			scan_path: s.scan_path,
			frequency: s.frequency,
			quarantine_on_detect: s.quarantine_on_detect
		};
		scheduleDialogOpen = true;
	}

	async function handleSaveSchedule() {
		savingSchedule = true;
		try {
			if (editingSchedule) {
				await securityApi.updateSchedule(editingSchedule.id, scheduleForm);
				toast.success('Schedule updated');
			} else {
				await securityApi.createSchedule(scheduleForm);
				toast.success('Schedule created');
			}
			scheduleDialogOpen = false;
			await loadSchedules();
		} catch (err) {
			toast.error('Failed to save schedule', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			savingSchedule = false;
		}
	}

	function openDeleteSchedule(id: number) {
		deletingScheduleId = id;
		deleteScheduleOpen = true;
	}

	async function handleDeleteSchedule() {
		if (deletingScheduleId === null) return;
		try {
			await securityApi.deleteSchedule(deletingScheduleId);
			toast.success('Schedule deleted');
			deleteScheduleOpen = false;
			await loadSchedules();
		} catch (err) {
			toast.error('Failed to delete schedule', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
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

	let totalPages = $derived(Math.ceil(historyTotal / 20));
</script>

<svelte:head>
	<title>Virus Scanner - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Virus Scanner"
		description="Scan for malware, manage quarantine, and schedule automated scans"
	>
		{#snippet actions()}
			<Button variant="outline" onclick={loadAll} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	<!-- ClamAV Status Banner -->
	{#if clamavStatus !== null}
		{#if !clamavStatus.installed}
			<!-- Not installed -->
			<Card.Root class="border-amber-500/50 bg-amber-50 dark:bg-amber-950/20">
				<Card.Content class="flex flex-col gap-4 p-4 sm:flex-row sm:items-center sm:justify-between">
					<div class="flex items-start gap-3">
						<AlertTriangle class="mt-0.5 h-5 w-5 shrink-0 text-amber-500" />
						<div>
							<p class="font-medium text-amber-800 dark:text-amber-200">ClamAV Not Installed</p>
							<p class="mt-1 text-sm text-amber-700 dark:text-amber-300">
								Install ClamAV to enable malware scanning. On-demand scanning uses minimal resources.
								Your server has <strong>{clamavStatus.total_ram_mb} MB</strong> RAM.
							</p>
						</div>
					</div>
					<Button
						variant="outline"
						class="shrink-0 border-amber-500/50 text-amber-800 hover:bg-amber-100 dark:text-amber-200 dark:hover:bg-amber-900/30"
						onclick={handleClamavInstall}
						disabled={clamavInstalling}
					>
						{#if clamavInstalling}
							<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
							Installing...
						{:else}
							<Download class="mr-2 h-4 w-4" />
							Install ClamAV
						{/if}
					</Button>
				</Card.Content>
			</Card.Root>
		{:else}
			<!-- Installed — show daemon status -->
			<Card.Root class="border-muted">
				<Card.Content class="flex flex-col gap-4 p-4 sm:flex-row sm:items-center sm:justify-between">
					<div class="flex items-start gap-3">
						<ShieldCheck class="mt-0.5 h-5 w-5 shrink-0 text-emerald-500" />
						<div>
							<div class="flex items-center gap-2">
								<p class="font-medium">ClamAV</p>
								{#if clamavStatus.version}
									<Badge variant="secondary" class="text-xs">{clamavStatus.version}</Badge>
								{/if}
							</div>
							<div class="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-sm text-muted-foreground">
								<span>
									On-demand scanning: <Badge class="bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/20 ml-1">Available</Badge>
								</span>
								<span>
									Real-time daemon:
									{#if clamavStatus.daemon_running}
										<Badge class="bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/20 ml-1">Running</Badge>
										<span class="ml-1 text-xs">({clamavStatus.daemon_ram_mb} MB RAM)</span>
									{:else}
										<Badge variant="secondary" class="ml-1">Disabled</Badge>
										<span class="ml-1 text-xs">(saves ~900 MB RAM)</span>
									{/if}
								</span>
								<span class="flex items-center gap-1">
									<MemoryStick class="h-3.5 w-3.5" />
									{clamavStatus.available_ram_mb} MB available / {clamavStatus.total_ram_mb} MB total
								</span>
							</div>
							{#if !clamavStatus.daemon_running && clamavStatus.total_ram_mb < clamavStatus.recommended_ram_mb}
								<p class="mt-2 text-xs text-amber-600 dark:text-amber-400">
									<AlertTriangle class="mr-1 inline h-3 w-3" />
									Real-time daemon recommended for servers with {clamavStatus.recommended_ram_mb / 1024} GB+ RAM.
									Your server has {(clamavStatus.total_ram_mb / 1024).toFixed(1)} GB.
								</p>
							{/if}
						</div>
					</div>
					<Button
						variant="outline"
						size="sm"
						class="shrink-0"
						onclick={handleToggleDaemon}
						disabled={clamavTogglingDaemon}
					>
						{#if clamavTogglingDaemon}
							<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
							{clamavStatus.daemon_running ? 'Stopping...' : 'Starting...'}
						{:else if clamavStatus.daemon_running}
							<PowerOff class="mr-2 h-4 w-4" />
							Disable Daemon
						{:else}
							<Power class="mr-2 h-4 w-4" />
							Enable Daemon
						{/if}
					</Button>
				</Card.Content>
			</Card.Root>
		{/if}
	{/if}

	<Tabs.Root bind:value={activeTab}>
		<Tabs.List>
			<Tabs.Trigger value="scan">Scan Now</Tabs.Trigger>
			<Tabs.Trigger value="history">History</Tabs.Trigger>
			<Tabs.Trigger value="quarantine">Quarantine</Tabs.Trigger>
			<Tabs.Trigger value="schedules">Schedules</Tabs.Trigger>
		</Tabs.List>

		<!-- Scan Now Tab -->
		<Tabs.Content value="scan">
			<Card.Root>
				<Card.Header>
					<Card.Title>Run ClamAV Scan</Card.Title>
					<Card.Description>
						Scan a directory for malware. Large directories may take several minutes.
					</Card.Description>
				</Card.Header>
				<Card.Content class="space-y-4">
					<div class="flex flex-col gap-3 sm:flex-row sm:items-end">
						<div class="flex-1 space-y-2">
							<Label for="scan-path">Directory Path</Label>
							<Input
								id="scan-path"
								placeholder="/home/"
								bind:value={scanPath}
								disabled={scanning}
							/>
						</div>
						<div class="flex items-center gap-3">
							<div class="flex items-center gap-2">
								<Switch bind:checked={quarantineOnScan} disabled={scanning} />
								<Label>Quarantine</Label>
							</div>
							<Button onclick={handleScan} disabled={scanning}>
								{#if scanning}
									<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
									Scanning...
								{:else}
									<Search class="mr-2 h-4 w-4" />
									Scan
								{/if}
							</Button>
						</div>
					</div>

					{#if scanResult && scanResult.status === 'running'}
						<div class="flex items-center gap-2 rounded-md border p-4 text-sm text-muted-foreground">
							<RefreshCw class="h-4 w-4 shrink-0 animate-spin" />
							<span class="min-w-0 break-words">
								Scanning {scanResult.scan_path} — this can take several minutes. You can leave this
								page; the result will be in History.
							</span>
						</div>
					{:else if !scanResult && !scanning && lastFailed}
						<div
							class="flex items-start gap-2 rounded-md border border-red-200 bg-red-50 p-3 dark:border-red-900 dark:bg-red-950/50"
							data-testid="virus-scan-incomplete"
						>
							<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-red-500" />
							<div class="min-w-0 text-sm text-red-700 dark:text-red-400">
								<p class="font-medium">
									The last scan ({new Date(lastFailed.started_at).toLocaleString()}) did not complete.
								</p>
								<pre class="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-words text-xs">{lastFailed.output ?? ''}</pre>
							</div>
						</div>
					{:else if scanResult}
						<div class="space-y-3 rounded-md border p-4">
							{#if scanResult.status === 'failed'}
								<div class="flex items-center gap-2 text-sm text-red-600 dark:text-red-400">
									<AlertTriangle class="h-4 w-4 shrink-0" />
									The scan failed — see the output below.
								</div>
							{/if}
							<div class="flex flex-wrap items-center gap-4">
								<div class="flex items-center gap-2">
									<Search class="h-4 w-4 text-muted-foreground" />
									<span class="text-sm"><strong>{scanResult.scanned_files}</strong> files scanned</span>
								</div>
								<div class="flex items-center gap-2">
									{#if scanResult.infected_files > 0}
										<Bug class="h-4 w-4 text-red-500" />
										<span class="text-sm text-red-500"><strong>{scanResult.infected_files}</strong> infected</span>
									{:else}
										<ShieldCheck class="h-4 w-4 text-emerald-500" />
										<span class="text-sm text-emerald-600 dark:text-emerald-400">No threats found</span>
									{/if}
								</div>
								{#if scanResult.quarantined_files > 0}
									<div class="flex items-center gap-2">
										<Archive class="h-4 w-4 text-yellow-500" />
										<span class="text-sm"><strong>{scanResult.quarantined_files}</strong> quarantined</span>
									</div>
								{/if}
							</div>

							{#if scanResult.output}
								<div class="space-y-2">
									<Label>Scan Output</Label>
									<pre class="max-h-80 overflow-auto rounded-md border bg-muted/50 p-4 text-xs font-mono leading-relaxed">{scanResult.output}</pre>
								</div>
							{/if}
						</div>
					{/if}
				</Card.Content>
			</Card.Root>
		</Tabs.Content>

		<!-- History Tab -->
		<Tabs.Content value="history">
			<Card.Root>
				<Card.Header>
					<Card.Title>Scan History</Card.Title>
					<Card.Description>Previous virus scan results</Card.Description>
				</Card.Header>
				<Card.Content>
					{#if historyLoading}
						<div class="space-y-2">
							{#each Array(5) as _, i (i)}
								<Skeleton class="h-12 w-full" />
							{/each}
						</div>
					{:else if history.length === 0}
						<EmptyState
							icon={Bug}
							title="No scan history"
							description="Run a scan to see results here."
						/>
					{:else}
						<div class="rounded-md border overflow-x-auto">
							<Table.Root>
								<Table.Header>
									<Table.Row>
										<Table.Head>Started</Table.Head>
										<Table.Head>Path</Table.Head>
										<Table.Head>Status</Table.Head>
										<Table.Head>Scanned</Table.Head>
										<Table.Head>Infected</Table.Head>
										<Table.Head>Duration</Table.Head>
									</Table.Row>
								</Table.Header>
								<Table.Body>
									{#each history as scan (scan.id)}
										<Table.Row>
											<Table.Cell class="text-sm whitespace-nowrap">
												{formatDate(scan.started_at)}
											</Table.Cell>
											<Table.Cell class="font-mono text-sm">{scan.scan_path}</Table.Cell>
											<Table.Cell>
												<Badge class={statusBadgeClass(scan.status)}>
													{scan.status}
												</Badge>
											</Table.Cell>
											<Table.Cell>{scan.scanned_files}</Table.Cell>
											<Table.Cell class={scan.infected_files > 0 ? 'text-red-500' : ''}>
												{scan.infected_files}
											</Table.Cell>
											<Table.Cell class="text-sm text-muted-foreground">
												{scan.duration_secs !== null ? `${scan.duration_secs}s` : '--'}
											</Table.Cell>
										</Table.Row>
									{/each}
								</Table.Body>
							</Table.Root>
						</div>

						{#if totalPages > 1}
							<div class="mt-4 flex items-center justify-center gap-2">
								<Button
									variant="outline"
									size="sm"
									disabled={historyPage <= 1}
									onclick={() => { historyPage--; loadHistory(); }}
								>
									Previous
								</Button>
								<span class="text-sm text-muted-foreground">
									Page {historyPage} of {totalPages}
								</span>
								<Button
									variant="outline"
									size="sm"
									disabled={historyPage >= totalPages}
									onclick={() => { historyPage++; loadHistory(); }}
								>
									Next
								</Button>
							</div>
						{/if}
					{/if}
				</Card.Content>
			</Card.Root>
		</Tabs.Content>

		<!-- Quarantine Tab -->
		<Tabs.Content value="quarantine">
			<Card.Root>
				<Card.Header>
					<Card.Title>Quarantined Files</Card.Title>
					<Card.Description>Files isolated due to malware detection</Card.Description>
				</Card.Header>
				<Card.Content>
					{#if quarantineLoading}
						<div class="space-y-2">
							{#each Array(3) as _, i (i)}
								<Skeleton class="h-12 w-full" />
							{/each}
						</div>
					{:else if quarantinedFiles.length === 0}
						<EmptyState
							icon={Archive}
							title="No quarantined files"
							description="Files detected as threats will appear here."
						/>
					{:else}
						<div class="rounded-md border overflow-x-auto">
							<Table.Root>
								<Table.Header>
									<Table.Row>
										<Table.Head>Original Path</Table.Head>
										<Table.Head>Threat</Table.Head>
										<Table.Head>Size</Table.Head>
										<Table.Head>Status</Table.Head>
										<Table.Head>Date</Table.Head>
										<Table.Head>Actions</Table.Head>
									</Table.Row>
								</Table.Header>
								<Table.Body>
									{#each quarantinedFiles as file (file.id)}
										<Table.Row>
											<Table.Cell class="font-mono text-sm max-w-xs truncate">
												{file.original_path}
											</Table.Cell>
											<Table.Cell>
												<Badge variant="destructive">{file.threat_name}</Badge>
											</Table.Cell>
											<Table.Cell class="text-sm">
												{file.file_size !== null ? `${(file.file_size / 1024).toFixed(1)} KB` : '--'}
											</Table.Cell>
											<Table.Cell>
												<Badge variant="secondary">{file.status}</Badge>
											</Table.Cell>
											<Table.Cell class="text-sm whitespace-nowrap">
												{formatDate(file.quarantined_at)}
											</Table.Cell>
											<Table.Cell>
												<div class="flex gap-1">
													<Button
														variant="ghost"
														size="icon"
														class="h-8 w-8"
														onclick={() => openQuarantineAction(file.id, 'restore')}
													>
														<RotateCcw class="h-4 w-4" />
														<span class="sr-only">Restore</span>
													</Button>
													<Button
														variant="ghost"
														size="icon"
														class="h-8 w-8 text-destructive hover:text-destructive"
														onclick={() => openQuarantineAction(file.id, 'delete')}
													>
														<Trash2 class="h-4 w-4" />
														<span class="sr-only">Delete</span>
													</Button>
												</div>
											</Table.Cell>
										</Table.Row>
									{/each}
								</Table.Body>
							</Table.Root>
						</div>
					{/if}
				</Card.Content>
			</Card.Root>
		</Tabs.Content>

		<!-- Schedules Tab -->
		<Tabs.Content value="schedules">
			<Card.Root>
				<Card.Header>
					<div class="flex items-center justify-between">
						<div>
							<Card.Title>Scan Schedules</Card.Title>
							<Card.Description>Automated malware scan schedules</Card.Description>
						</div>
						<Button size="sm" onclick={openAddSchedule}>
							<Plus class="mr-2 h-4 w-4" />
							Add Schedule
						</Button>
					</div>
				</Card.Header>
				<Card.Content>
					{#if schedulesLoading}
						<div class="space-y-2">
							{#each Array(3) as _, i (i)}
								<Skeleton class="h-12 w-full" />
							{/each}
						</div>
					{:else if schedules.length === 0}
						<EmptyState
							icon={Clock}
							title="No schedules configured"
							description="Create a schedule to automate malware scanning."
						>
							{#snippet actions()}
								<Button onclick={openAddSchedule}>
									<Plus class="mr-2 h-4 w-4" />
									Add Schedule
								</Button>
							{/snippet}
						</EmptyState>
					{:else}
						<div class="rounded-md border overflow-x-auto">
							<Table.Root>
								<Table.Header>
									<Table.Row>
										<Table.Head>Path</Table.Head>
										<Table.Head>Frequency</Table.Head>
										<Table.Head>Quarantine</Table.Head>
										<Table.Head>Last Run</Table.Head>
										<Table.Head>Next Run</Table.Head>
										<Table.Head>Status</Table.Head>
										<Table.Head>Actions</Table.Head>
									</Table.Row>
								</Table.Header>
								<Table.Body>
									{#each schedules as schedule (schedule.id)}
										<Table.Row>
											<Table.Cell class="font-mono text-sm">{schedule.scan_path}</Table.Cell>
											<Table.Cell>
												<Badge variant="secondary">{schedule.frequency}</Badge>
											</Table.Cell>
											<Table.Cell>
												{#if schedule.quarantine_on_detect}
													<Badge class="bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/20">Yes</Badge>
												{:else}
													<Badge variant="secondary">No</Badge>
												{/if}
											</Table.Cell>
											<Table.Cell class="text-sm whitespace-nowrap">
												{formatDate(schedule.last_run)}
											</Table.Cell>
											<Table.Cell class="text-sm whitespace-nowrap">
												{formatDate(schedule.next_run)}
											</Table.Cell>
											<Table.Cell>
												{#if schedule.is_active}
													<Badge class="bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/20">Active</Badge>
												{:else}
													<Badge variant="secondary">Inactive</Badge>
												{/if}
											</Table.Cell>
											<Table.Cell>
												<div class="flex gap-1">
													<Button
														variant="ghost"
														size="icon"
														class="h-8 w-8"
														onclick={() => openEditSchedule(schedule)}
													>
														<RefreshCw class="h-4 w-4" />
														<span class="sr-only">Edit</span>
													</Button>
													<Button
														variant="ghost"
														size="icon"
														class="h-8 w-8 text-destructive hover:text-destructive"
														onclick={() => openDeleteSchedule(schedule.id)}
													>
														<Trash2 class="h-4 w-4" />
														<span class="sr-only">Delete</span>
													</Button>
												</div>
											</Table.Cell>
										</Table.Row>
									{/each}
								</Table.Body>
							</Table.Root>
						</div>
					{/if}
				</Card.Content>
			</Card.Root>
		</Tabs.Content>
	</Tabs.Root>
</div>

<!-- Schedule Dialog -->
<Dialog.Root bind:open={scheduleDialogOpen}>
	<Dialog.Content class="sm:max-w-[425px]">
		<Dialog.Header>
			<Dialog.Title>{editingSchedule ? 'Edit Schedule' : 'Add Schedule'}</Dialog.Title>
			<Dialog.Description>Configure automated malware scanning.</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="space-y-2">
				<Label for="sched-path">Scan Path</Label>
				<Input id="sched-path" bind:value={scheduleForm.scan_path} disabled={savingSchedule} />
			</div>
			<div class="space-y-2">
				<Label>Frequency</Label>
				<Select.Root type="single" bind:value={scheduleForm.frequency}>
					<Select.Trigger class="w-full" disabled={savingSchedule}>
						{scheduleForm.frequency}
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="hourly">Hourly</Select.Item>
						<Select.Item value="daily">Daily</Select.Item>
						<Select.Item value="weekly">Weekly</Select.Item>
						<Select.Item value="monthly">Monthly</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>
			<div class="flex items-center gap-2">
				<Switch bind:checked={scheduleForm.quarantine_on_detect} disabled={savingSchedule} />
				<Label>Quarantine infected files automatically</Label>
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (scheduleDialogOpen = false)} disabled={savingSchedule}>
				Cancel
			</Button>
			<Button onclick={handleSaveSchedule} disabled={savingSchedule}>
				{#if savingSchedule}
					Saving...
				{:else}
					{editingSchedule ? 'Update' : 'Create'}
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Quarantine Action Confirmation -->
<ConfirmDialog
	bind:open={quarantineActionOpen}
	title={quarantineActionType === 'restore' ? 'Restore File' : 'Delete File'}
	description={quarantineActionType === 'restore'
		? 'Are you sure you want to restore this file to its original location? This may pose a security risk.'
		: 'Are you sure you want to permanently delete this quarantined file?'}
	confirmLabel={quarantineActionType === 'restore' ? 'Restore' : 'Delete'}
	onConfirm={handleQuarantineAction}
/>

<!-- Delete Schedule Confirmation -->
<ConfirmDialog
	bind:open={deleteScheduleOpen}
	title="Delete Schedule"
	description="Are you sure you want to delete this scan schedule?"
	confirmLabel="Delete"
	onConfirm={handleDeleteSchedule}
/>
