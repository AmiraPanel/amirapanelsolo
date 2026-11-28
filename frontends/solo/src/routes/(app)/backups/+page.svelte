<script lang="ts">
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { backupsApi } from '$lib/api/backups';
	// Solo Full: remote destinations (the Community export's counterpart has
	// none and shows no picker; Community backups are local).
	import RemoteDestinationSelect, { listRemoteDestinations } from '$lib/components/backups/remote-destination-select.svelte';
	import type { Backup, BackupSchedule, BackupDestination } from '$lib/types';
	import { formatBytes, relativeTime } from '$lib/utils/format';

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
	import * as Select from '$lib/components/ui/select';
	import {
		Archive,
		Clock,
		Calendar,
		Plus,
		Trash2,
		RefreshCw,
		Download,
		RotateCcw,
		Pencil,
		Upload,
		Layers
	} from '@lucide/svelte';

	// ── State ──────────────────────────────────────────────────────────
	let loading = $state(true);
	let backups = $state<Backup[]>([]);
	let schedules = $state<BackupSchedule[]>([]);
	let destinations = $state<BackupDestination[]>([]);

	// Create Backup Dialog
	let createBackupDialogOpen = $state(false);
	let creatingBackup = $state(false);
	let newBackupType = $state('full');
	let newBackupMode = $state('full');
	let newBackupDestination = $state('');

	// Create Schedule Dialog
	let createScheduleDialogOpen = $state(false);
	let creatingSchedule = $state(false);
	let newScheduleType = $state('full');
	let newScheduleFrequency = $state('daily');
	let newScheduleRetention = $state(5);
	let newScheduleTime = $state('');
	let newSchedIncremental = $state(false);
	let newSchedFullFrequency = $state('weekly');
	let newSchedDestination = $state('');

	// Edit Schedule Dialog
	let editScheduleDialogOpen = $state(false);
	let editingSchedule = $state(false);
	let editScheduleId = $state<string | null>(null);
	let editScheduleFrequency = $state('daily');
	let editScheduleRetention = $state(5);
	let editScheduleTime = $state('');
	let editScheduleOrigTime = '';
	let editScheduleActive = $state(true);
	let editSchedIncremental = $state(false);
	let editSchedFullFrequency = $state('weekly');
	let editSchedDestination = $state('');

	// Chain Restore Dialog (incremental backups)
	let chainBackups = $state<Backup[]>([]);
	let showChainDialog = $state(false);
	let chainRestoreId = $state('');
	let restoringChain = $state(false);

	// Restore Confirmation
	let restoreDialogOpen = $state(false);
	let restoringBackupId = $state<string | null>(null);

	// Delete Backup Confirmation
	let deleteBackupDialogOpen = $state(false);
	let deletingBackupId = $state<string | null>(null);

	// Delete Schedule Confirmation
	let deleteScheduleDialogOpen = $state(false);
	let deletingScheduleId = $state<string | null>(null);

	// Polling
	let pollInterval = $state<ReturnType<typeof setInterval> | null>(null);

	// ── Derived ────────────────────────────────────────────────────────
	let totalBackups = $derived(backups.length);
	let activeSchedules = $derived(schedules.filter((s) => s.is_active).length);
	let lastBackup = $derived.by(() => {
		const completed = backups.filter((b) => b.status === 'completed' && b.completed_at);
		if (completed.length === 0) return null;
		completed.sort(
			(a, b) => new Date(b.completed_at!).getTime() - new Date(a.completed_at!).getTime()
		);
		return completed[0];
	});
	let hasInProgress = $derived(backups.some((b) => b.status === 'in_progress'));

	// ── Data Loading ───────────────────────────────────────────────────
	async function loadBackups() {
		try {
			backups = await backupsApi.list();
		} catch (err) {
			toast.error('Failed to load backups', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	async function loadSchedules() {
		try {
			schedules = await backupsApi.listSchedules();
		} catch (err) {
			toast.error('Failed to load backup schedules', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	async function loadDestinations() {
		try {
			destinations = await listRemoteDestinations();
		} catch {
			// Destinations are optional; silently ignore if unavailable
		}
	}

	async function loadAll() {
		loading = true;
		try {
			await Promise.all([loadBackups(), loadSchedules(), loadDestinations()]);
		} finally {
			loading = false;
		}
	}

	// ── Polling for in-progress backups ────────────────────────────────
	$effect(() => {
		if (hasInProgress) {
			if (!pollInterval) {
				pollInterval = setInterval(() => {
					loadBackups();
				}, 5000);
			}
		} else {
			if (pollInterval) {
				clearInterval(pollInterval);
				pollInterval = null;
			}
		}
	});

	onMount(() => {
		loadAll();
		return () => {
			if (pollInterval) {
				clearInterval(pollInterval);
				pollInterval = null;
			}
		};
	});

	// ── Create Backup ──────────────────────────────────────────────────
	function openCreateBackupDialog() {
		newBackupType = 'full';
		newBackupMode = 'full';
		newBackupDestination = '';
		createBackupDialogOpen = true;
	}

	async function handleCreateBackup() {
		creatingBackup = true;
		try {
			await backupsApi.create({
				backup_type: newBackupType,
				backup_mode: newBackupMode,
				destination_id: newBackupDestination || undefined
			});
			toast.success('Backup started');
			createBackupDialogOpen = false;
			await loadBackups();
		} catch (err) {
			toast.error('Failed to create backup', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			creatingBackup = false;
		}
	}

	// ── Download Backup ────────────────────────────────────────────────
	async function handleDownload(id: string) {
		try {
			await backupsApi.download(id);
			toast.success('Backup download started');
		} catch (err) {
			toast.error('Failed to download backup', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	// ── Restore Backup ─────────────────────────────────────────────────
	async function openRestoreDialog(id: string) {
		const backup = backups.find((b) => b.id === id);
		if (backup?.backup_mode === 'incremental') {
			try {
				chainBackups = await backupsApi.getChain(id);
				chainRestoreId = id;
				showChainDialog = true;
			} catch (err) {
				toast.error('Failed to load backup chain', {
					description: err instanceof Error ? err.message : 'Unknown error'
				});
			}
			return;
		}
		restoringBackupId = id;
		restoreDialogOpen = true;
	}

	async function handleChainRestore() {
		if (!chainRestoreId) return;
		restoringChain = true;
		try {
			await backupsApi.restore(chainRestoreId);
			toast.success('Incremental backup chain restored');
			showChainDialog = false;
			chainRestoreId = '';
			chainBackups = [];
			await loadBackups();
		} catch (err) {
			toast.error('Failed to restore backup chain', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			restoringChain = false;
		}
	}

	async function handleRestore() {
		if (!restoringBackupId) return;
		try {
			await backupsApi.restore(restoringBackupId);
			toast.success('Backup restored');
			restoreDialogOpen = false;
			restoringBackupId = null;
			await loadBackups();
		} catch (err) {
			toast.error('Failed to restore backup', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
			// Rethrow so <ConfirmDialog> keeps the dialog open on failure —
			// it only closes when onConfirm resolves.
			throw err;
		}
	}

	// ── Delete Backup ──────────────────────────────────────────────────
	function openDeleteBackupDialog(id: string) {
		deletingBackupId = id;
		deleteBackupDialogOpen = true;
	}

	async function handleDeleteBackup() {
		if (!deletingBackupId) return;
		try {
			await backupsApi.delete(deletingBackupId);
			toast.success('Backup deleted');
			deleteBackupDialogOpen = false;
			deletingBackupId = null;
			await loadBackups();
		} catch (err) {
			toast.error('Failed to delete backup', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
			// Rethrow so <ConfirmDialog> keeps the dialog open on failure —
			// it only closes when onConfirm resolves.
			throw err;
		}
	}

	// ── Create Schedule ────────────────────────────────────────────────
	function openCreateScheduleDialog() {
		newScheduleType = 'full';
		newScheduleFrequency = 'daily';
		newScheduleRetention = 5;
		newScheduleTime = '';
		newSchedIncremental = false;
		newSchedFullFrequency = 'weekly';
		newSchedDestination = '';
		createScheduleDialogOpen = true;
	}

	async function handleCreateSchedule() {
		creatingSchedule = true;
		try {
			await backupsApi.createSchedule({
				backup_type: newScheduleType,
				schedule: newScheduleFrequency,
				retention_count: newScheduleRetention,
				time_of_day:
					newScheduleFrequency !== 'hourly' && newScheduleTime ? newScheduleTime : undefined,
				incremental_enabled: newSchedIncremental || undefined,
				full_frequency: newSchedIncremental ? newSchedFullFrequency : undefined,
				destination_id: newSchedDestination || undefined
			});
			toast.success('Backup schedule created');
			createScheduleDialogOpen = false;
			await loadSchedules();
		} catch (err) {
			toast.error('Failed to create schedule', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			creatingSchedule = false;
		}
	}

	// ── Edit Schedule ──────────────────────────────────────────────────
	function openEditScheduleDialog(schedule: BackupSchedule) {
		editScheduleId = schedule.id;
		editScheduleFrequency = schedule.schedule;
		editScheduleRetention = schedule.retention_count;
		editScheduleTime = schedule.time_of_day ?? '';
		editScheduleOrigTime = editScheduleTime;
		editScheduleActive = schedule.is_active ?? true;
		editSchedIncremental = schedule.incremental_enabled ?? false;
		editSchedFullFrequency = schedule.full_frequency ?? 'weekly';
		editSchedDestination = schedule.destination_id ?? '';
		editScheduleDialogOpen = true;
	}

	async function handleEditSchedule() {
		if (!editScheduleId) return;
		editingSchedule = true;
		try {
			await backupsApi.updateSchedule(editScheduleId, {
				schedule: editScheduleFrequency,
				retention_count: editScheduleRetention,
				// Sent only when changed, so other edits keep the next run as it is.
				time_of_day: (() => {
					const t = editScheduleFrequency !== 'hourly' ? editScheduleTime : '';
					return t === editScheduleOrigTime ? undefined : t || null;
				})(),
				is_active: editScheduleActive,
				incremental_enabled: editSchedIncremental,
				full_frequency: editSchedIncremental ? editSchedFullFrequency : undefined,
				destination_id: editSchedDestination || null
			});
			toast.success('Schedule updated');
			editScheduleDialogOpen = false;
			editScheduleId = null;
			await loadSchedules();
		} catch (err) {
			toast.error('Failed to update schedule', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			editingSchedule = false;
		}
	}

	// ── Delete Schedule ────────────────────────────────────────────────
	function openDeleteScheduleDialog(id: string) {
		deletingScheduleId = id;
		deleteScheduleDialogOpen = true;
	}

	async function handleDeleteSchedule() {
		if (!deletingScheduleId) return;
		try {
			await backupsApi.deleteSchedule(deletingScheduleId);
			toast.success('Schedule deleted');
			deleteScheduleDialogOpen = false;
			deletingScheduleId = null;
			await loadSchedules();
		} catch (err) {
			toast.error('Failed to delete schedule', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
			// Rethrow so <ConfirmDialog> keeps the dialog open on failure —
			// it only closes when onConfirm resolves.
			throw err;
		}
	}

	// ── Helpers ────────────────────────────────────────────────────────
	function capitalize(str: string): string {
		return str.charAt(0).toUpperCase() + str.slice(1).replace(/_/g, ' ');
	}

	function formatDate(dateStr: string | null): string {
		if (!dateStr) return '--';
		return relativeTime(dateStr);
	}

	function formatDateFull(dateStr: string | null): string {
		if (!dateStr) return '--';
		return new Date(dateStr).toLocaleString();
	}

	const backupTypeLabels: Record<string, string> = {
		full: 'Full',
		files: 'Files Only',
		database: 'Database Only',
		email: 'Email Only'
	};

	const scheduleFrequencyLabels: Record<string, string> = {
		hourly: 'Hourly',
		daily: 'Daily',
		weekly: 'Weekly',
		monthly: 'Monthly'
	};

	const backupModeLabels: Record<string, string> = {
		full: 'Full',
		incremental: 'Incremental'
	};

	const fullFrequencyLabels: Record<string, string> = {
		daily: 'Daily',
		weekly: 'Weekly',
		biweekly: 'Biweekly',
		monthly: 'Monthly'
	};

	function getDestinationName(destId: string | null): string {
		if (!destId) return '\u2014';
		const dest = destinations.find((d) => d.id === destId);
		return dest?.name ?? '\u2014';
	}
</script>

<svelte:head>
	<title>{pageTitle('Backups', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<!-- Page Header -->
	<PageHeader
		title="Backups"
		description="Create and manage backups of your hosting data"
	>
		{#snippet actions()}
			<Button onclick={openCreateBackupDialog}>
				<Plus class="mr-2 h-4 w-4" />
				Create Backup
			</Button>
			<Button variant="outline" onclick={loadAll} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	<!-- ── Summary Cards ─────────────────────────────────────────────── -->
	{#if loading}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
			{#each Array(3) as _, i (i)}
				<Card.Root>
					<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
						<Skeleton class="h-4 w-24" />
						<Skeleton class="h-4 w-4" />
					</Card.Header>
					<Card.Content>
						<Skeleton class="h-8 w-16" />
					</Card.Content>
				</Card.Root>
			{/each}
		</div>
	{:else}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Total Backups</Card.Title>
					<Archive class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold">{totalBackups}</div>
					<p class="text-xs text-muted-foreground">
						backup{totalBackups === 1 ? '' : 's'} available
					</p>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Active Schedules</Card.Title>
					<Clock class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold">{activeSchedules}</div>
					<p class="text-xs text-muted-foreground">
						of {schedules.length} schedule{schedules.length === 1 ? '' : 's'} active
					</p>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Last Backup</Card.Title>
					<Calendar class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					{@const last = lastBackup}
					{#if last}
						<div class="text-2xl font-bold">{formatDate(last.completed_at)}</div>
						<p class="text-xs text-muted-foreground">
							{capitalize(last.backup_type)} backup
						</p>
					{:else}
						<div class="text-2xl font-bold">--</div>
						<p class="text-xs text-muted-foreground">No completed backups</p>
					{/if}
				</Card.Content>
			</Card.Root>
		</div>
	{/if}

	<!-- ── Backups Table Card ──────────────────────────────────────────── -->
	<Card.Root>
		<Card.Header>
			<div class="flex items-center justify-between">
				<div>
					<Card.Title>Backups</Card.Title>
					<Card.Description>
						View and manage your account backups.
					</Card.Description>
				</div>
			</div>
		</Card.Header>
		<Card.Content>
			{#if loading}
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Type</Table.Head>
								<Table.Head>Mode</Table.Head>
								<Table.Head>Status</Table.Head>
								<Table.Head>Remote</Table.Head>
								<Table.Head>Size</Table.Head>
								<Table.Head>Created</Table.Head>
								<Table.Head class="w-[140px]">Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each Array(5) as _, i (i)}
								<Table.Row>
									<Table.Cell><Skeleton class="h-5 w-16 rounded-full" /></Table.Cell>
									<Table.Cell><Skeleton class="h-5 w-12 rounded-full" /></Table.Cell>
									<Table.Cell><Skeleton class="h-5 w-20 rounded-full" /></Table.Cell>
									<Table.Cell><Skeleton class="h-5 w-16 rounded-full" /></Table.Cell>
									<Table.Cell><Skeleton class="h-4 w-16" /></Table.Cell>
									<Table.Cell><Skeleton class="h-4 w-20" /></Table.Cell>
									<Table.Cell>
										<div class="flex gap-1">
											<Skeleton class="h-8 w-8" />
											<Skeleton class="h-8 w-8" />
											<Skeleton class="h-8 w-8" />
										</div>
									</Table.Cell>
								</Table.Row>
							{/each}
						</Table.Body>
					</Table.Root>
				</div>
			{:else if backups.length === 0}
				<EmptyState
					icon={Archive}
					title="No backups"
					description="Create your first backup to protect your hosting data."
				>
					{#snippet actions()}
						<Button onclick={openCreateBackupDialog}>
							<Plus class="mr-2 h-4 w-4" />
							Create Backup
						</Button>
					{/snippet}
				</EmptyState>
			{:else}
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Type</Table.Head>
								<Table.Head>Mode</Table.Head>
								<Table.Head>Status</Table.Head>
								<Table.Head>Remote</Table.Head>
								<Table.Head>Size</Table.Head>
								<Table.Head>Created</Table.Head>
								<Table.Head class="w-[140px]">Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each backups as backup (backup.id)}
								<Table.Row>
									<Table.Cell>
										<Badge variant="secondary">
											{capitalize(backup.backup_type)}
										</Badge>
									</Table.Cell>
									<Table.Cell>
										{#if backup.backup_mode === 'incremental'}
											<Badge class="bg-amber-500/15 text-amber-700 hover:bg-amber-500/15 dark:text-amber-400 border-amber-500/20">
												Incr
											</Badge>
										{:else}
											<Badge variant="secondary">Full</Badge>
										{/if}
									</Table.Cell>
									<Table.Cell>
										{#if backup.status === 'completed'}
											<Badge class="bg-emerald-500/15 text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-400 border-emerald-500/20">
												Completed
											</Badge>
										{:else if backup.status === 'in_progress'}
											<Badge class="bg-amber-500/15 text-amber-700 hover:bg-amber-500/15 dark:text-amber-400 border-amber-500/20">
												<RefreshCw class="mr-1 h-3 w-3 animate-spin" />
												In Progress
											</Badge>
										{:else if backup.status === 'failed'}
											<Badge variant="destructive">
												Failed
											</Badge>
										{:else}
											<Badge variant="outline">
												{capitalize(backup.status ?? 'pending')}
											</Badge>
										{/if}
									</Table.Cell>
									<Table.Cell>
										{#if backup.remote_status === 'uploading'}
											<Badge class="bg-amber-500/15 text-amber-700 hover:bg-amber-500/15 dark:text-amber-400 border-amber-500/20">
												<Upload class="mr-1 h-3 w-3 animate-pulse" />
												Uploading
											</Badge>
										{:else if backup.remote_status === 'completed'}
											<Badge class="bg-emerald-500/15 text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-400 border-emerald-500/20">
												Uploaded
											</Badge>
										{:else if backup.remote_status === 'failed'}
											<Badge variant="destructive">
												Upload Failed
											</Badge>
										{:else}
											<span class="text-sm text-muted-foreground">{'\u2014'}</span>
										{/if}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{backup.size_bytes ? formatBytes(backup.size_bytes) : '--'}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{formatDate(backup.created_at)}
									</Table.Cell>
									<Table.Cell>
										<div class="flex gap-1">
											{#if backup.status === 'completed'}
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													onclick={() => handleDownload(backup.id)}
												>
													<Download class="h-4 w-4" />
													<span class="sr-only">Download backup</span>
												</Button>
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													onclick={() => openRestoreDialog(backup.id)}
												>
													<RotateCcw class="h-4 w-4" />
													<span class="sr-only">Restore backup</span>
												</Button>
											{/if}
											<Button
												variant="ghost"
												size="icon"
												class="h-8 w-8 text-destructive hover:text-destructive"
												onclick={() => openDeleteBackupDialog(backup.id)}
											>
												<Trash2 class="h-4 w-4" />
												<span class="sr-only">Delete backup</span>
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

	<!-- ── Schedules Card ──────────────────────────────────────────────── -->
	<Card.Root>
		<Card.Header>
			<div class="flex items-center justify-between">
				<div>
					<Card.Title>Backup Schedules</Card.Title>
					<Card.Description>
						Automate your backups with recurring schedules.
					</Card.Description>
				</div>
				{#if !loading}
					<Button size="sm" onclick={openCreateScheduleDialog}>
						<Plus class="mr-2 h-4 w-4" />
						Add Schedule
					</Button>
				{/if}
			</div>
		</Card.Header>
		<Card.Content>
			{#if loading}
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Type</Table.Head>
								<Table.Head>Mode</Table.Head>
								<Table.Head>Frequency</Table.Head>
								<Table.Head>Retention</Table.Head>
								<Table.Head>Destination</Table.Head>
								<Table.Head>Active</Table.Head>
								<Table.Head>Next Run</Table.Head>
								<Table.Head>Last Run</Table.Head>
								<Table.Head class="w-[100px]">Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each Array(3) as _, i (i)}
								<Table.Row>
									<Table.Cell><Skeleton class="h-5 w-16 rounded-full" /></Table.Cell>
									<Table.Cell><Skeleton class="h-5 w-20 rounded-full" /></Table.Cell>
									<Table.Cell><Skeleton class="h-4 w-16" /></Table.Cell>
									<Table.Cell><Skeleton class="h-4 w-8" /></Table.Cell>
									<Table.Cell><Skeleton class="h-4 w-16" /></Table.Cell>
									<Table.Cell><Skeleton class="h-5 w-14 rounded-full" /></Table.Cell>
									<Table.Cell><Skeleton class="h-4 w-20" /></Table.Cell>
									<Table.Cell><Skeleton class="h-4 w-20" /></Table.Cell>
									<Table.Cell>
										<div class="flex gap-1">
											<Skeleton class="h-8 w-8" />
											<Skeleton class="h-8 w-8" />
										</div>
									</Table.Cell>
								</Table.Row>
							{/each}
						</Table.Body>
					</Table.Root>
				</div>
			{:else if schedules.length === 0}
				<EmptyState
					icon={Clock}
					title="No backup schedules"
					description="Set up automated backup schedules to protect your data."
				>
					{#snippet actions()}
						<Button onclick={openCreateScheduleDialog}>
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
								<Table.Head>Type</Table.Head>
								<Table.Head>Mode</Table.Head>
								<Table.Head>Frequency</Table.Head>
								<Table.Head>Retention</Table.Head>
								<Table.Head>Destination</Table.Head>
								<Table.Head>Active</Table.Head>
								<Table.Head>Next Run</Table.Head>
								<Table.Head>Last Run</Table.Head>
								<Table.Head class="w-[100px]">Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each schedules as schedule (schedule.id)}
								<Table.Row>
									<Table.Cell>
										<Badge variant="secondary">
											{capitalize(schedule.backup_type)}
										</Badge>
									</Table.Cell>
									<Table.Cell>
										{#if schedule.incremental_enabled}
											<Badge class="bg-amber-500/15 text-amber-700 hover:bg-amber-500/15 dark:text-amber-400 border-amber-500/20">
												Incremental
											</Badge>
										{:else}
											<Badge variant="secondary">Standard</Badge>
										{/if}
									</Table.Cell>
									<Table.Cell class="font-medium">
										{capitalize(schedule.schedule)}
										{#if schedule.time_of_day && schedule.schedule !== 'hourly'}
											<span class="text-sm font-normal text-muted-foreground">at {schedule.time_of_day}</span>
										{/if}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{schedule.retention_count} backup{schedule.retention_count === 1 ? '' : 's'}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{getDestinationName(schedule.destination_id)}
									</Table.Cell>
									<Table.Cell>
										{#if schedule.is_active}
											<Badge class="bg-emerald-500/15 text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-400 border-emerald-500/20">
												Active
											</Badge>
										{:else}
											<Badge variant="outline">Inactive</Badge>
										{/if}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{formatDate(schedule.next_run)}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{formatDate(schedule.last_run)}
									</Table.Cell>
									<Table.Cell>
										<div class="flex gap-1">
											<Button
												variant="ghost"
												size="icon"
												class="h-8 w-8"
												onclick={() => openEditScheduleDialog(schedule)}
											>
												<Pencil class="h-4 w-4" />
												<span class="sr-only">Edit schedule</span>
											</Button>
											<Button
												variant="ghost"
												size="icon"
												class="h-8 w-8 text-destructive hover:text-destructive"
												onclick={() => openDeleteScheduleDialog(schedule.id)}
											>
												<Trash2 class="h-4 w-4" />
												<span class="sr-only">Delete schedule</span>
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
</div>

<!-- ── Create Backup Dialog ────────────────────────────────────────────── -->
<Dialog.Root bind:open={createBackupDialogOpen}>
	<Dialog.Content class="sm:max-w-[425px]">
		<Dialog.Header>
			<Dialog.Title>Create Backup</Dialog.Title>
			<Dialog.Description>
				Start a new backup of your hosting data. This may take several minutes depending on the size of your data.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="space-y-2">
				<Label>Backup Type</Label>
				<Select.Root type="single" bind:value={newBackupType}>
					<Select.Trigger class="w-full" disabled={creatingBackup}>
						{backupTypeLabels[newBackupType] ?? capitalize(newBackupType)}
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="full">Full</Select.Item>
						<Select.Item value="files">Files Only</Select.Item>
						<Select.Item value="database">Database Only</Select.Item>
						<Select.Item value="email">Email Only</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>

			<div class="space-y-2">
				<Label>Backup Mode</Label>
				<Select.Root type="single" bind:value={newBackupMode}>
					<Select.Trigger class="w-full" disabled={creatingBackup}>
						{backupModeLabels[newBackupMode] ?? capitalize(newBackupMode)}
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="full">Full</Select.Item>
						<Select.Item value="incremental">Incremental</Select.Item>
					</Select.Content>
				</Select.Root>
				{#if newBackupMode === 'incremental'}
					<p class="text-xs text-muted-foreground">
						Saves only files changed since the last full backup.
					</p>
				{/if}
			</div>

			<RemoteDestinationSelect {destinations} bind:value={newBackupDestination} disabled={creatingBackup} />
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (createBackupDialogOpen = false)} disabled={creatingBackup}>
				Cancel
			</Button>
			<Button onclick={handleCreateBackup} disabled={creatingBackup}>
				{#if creatingBackup}
					<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
					Creating...
				{:else}
					Create Backup
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- ── Create Schedule Dialog ──────────────────────────────────────────── -->
<Dialog.Root bind:open={createScheduleDialogOpen}>
	<Dialog.Content class="sm:max-w-[425px]">
		<Dialog.Header>
			<Dialog.Title>Create Backup Schedule</Dialog.Title>
			<Dialog.Description>
				Set up an automated recurring backup schedule.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="space-y-2">
				<Label>Backup Type</Label>
				<Select.Root type="single" bind:value={newScheduleType}>
					<Select.Trigger class="w-full" disabled={creatingSchedule}>
						{backupTypeLabels[newScheduleType] ?? capitalize(newScheduleType)}
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="full">Full</Select.Item>
						<Select.Item value="files">Files Only</Select.Item>
						<Select.Item value="database">Database Only</Select.Item>
						<Select.Item value="email">Email Only</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>

			<div class="space-y-2">
				<Label>Frequency</Label>
				<Select.Root type="single" bind:value={newScheduleFrequency}>
					<Select.Trigger class="w-full" disabled={creatingSchedule}>
						{scheduleFrequencyLabels[newScheduleFrequency] ?? capitalize(newScheduleFrequency)}
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="hourly">Hourly</Select.Item>
						<Select.Item value="daily">Daily</Select.Item>
						<Select.Item value="weekly">Weekly</Select.Item>
						<Select.Item value="monthly">Monthly</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>

			{#if newScheduleFrequency !== 'hourly'}
				<div class="space-y-2">
					<Label for="schedule-time">Time of day (optional)</Label>
					<Input
						id="schedule-time"
						type="time"
						bind:value={newScheduleTime}
						placeholder="01:00"
						disabled={creatingSchedule}
					/>
					<p class="text-xs text-muted-foreground">
						Server time zone. Empty = 01:00 (before the 04:00 maintenance window); if 01:00 is taken, the next
						free half hour.
					</p>
				</div>
			{/if}

			<div class="space-y-2">
				<Label for="schedule-retention">Retention Count</Label>
				<Input
					id="schedule-retention"
					type="number"
					min={1}
					max={100}
					bind:value={newScheduleRetention}
					disabled={creatingSchedule}
				/>
				<p class="text-xs text-muted-foreground">
					Number of backups to keep before older ones are automatically deleted.
				</p>
			</div>

			<div class="flex items-center justify-between rounded-md border p-3">
				<div>
					<Label>Enable Incremental</Label>
					<p class="text-xs text-muted-foreground">Run incremental backups between full backups</p>
				</div>
				<Switch
					checked={newSchedIncremental}
					onCheckedChange={(v) => (newSchedIncremental = v)}
					disabled={creatingSchedule}
				/>
			</div>

			{#if newSchedIncremental}
				<div class="space-y-2">
					<Label>Full Backup Frequency</Label>
					<Select.Root type="single" bind:value={newSchedFullFrequency}>
						<Select.Trigger class="w-full" disabled={creatingSchedule}>
							{fullFrequencyLabels[newSchedFullFrequency] ?? capitalize(newSchedFullFrequency)}
						</Select.Trigger>
						<Select.Content>
							<Select.Item value="daily">Daily</Select.Item>
							<Select.Item value="weekly">Weekly</Select.Item>
							<Select.Item value="biweekly">Biweekly</Select.Item>
							<Select.Item value="monthly">Monthly</Select.Item>
						</Select.Content>
					</Select.Root>
					<p class="text-xs text-muted-foreground">
						How often a full backup is created. Incremental backups run on the normal schedule between full backups.
					</p>
				</div>
			{/if}

			<RemoteDestinationSelect {destinations} bind:value={newSchedDestination} disabled={creatingSchedule} />
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (createScheduleDialogOpen = false)} disabled={creatingSchedule}>
				Cancel
			</Button>
			<Button onclick={handleCreateSchedule} disabled={creatingSchedule}>
				{#if creatingSchedule}
					<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
					Creating...
				{:else}
					Create Schedule
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- ── Edit Schedule Dialog ────────────────────────────────────────────── -->
<Dialog.Root bind:open={editScheduleDialogOpen}>
	<Dialog.Content class="sm:max-w-[425px]">
		<Dialog.Header>
			<Dialog.Title>Edit Backup Schedule</Dialog.Title>
			<Dialog.Description>
				Update the frequency, retention, or active status of this schedule.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="space-y-2">
				<Label>Frequency</Label>
				<Select.Root type="single" bind:value={editScheduleFrequency}>
					<Select.Trigger class="w-full" disabled={editingSchedule}>
						{scheduleFrequencyLabels[editScheduleFrequency] ?? capitalize(editScheduleFrequency)}
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="hourly">Hourly</Select.Item>
						<Select.Item value="daily">Daily</Select.Item>
						<Select.Item value="weekly">Weekly</Select.Item>
						<Select.Item value="monthly">Monthly</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>

			{#if editScheduleFrequency !== 'hourly'}
				<div class="space-y-2">
					<Label for="edit-schedule-time">Time of day (optional)</Label>
					<Input
						id="edit-schedule-time"
						type="time"
						bind:value={editScheduleTime}
						disabled={editingSchedule}
					/>
					<p class="text-xs text-muted-foreground">Server time zone. Leave empty for no fixed time.</p>
				</div>
			{/if}

			<div class="space-y-2">
				<Label for="edit-retention">Retention Count</Label>
				<Input
					id="edit-retention"
					type="number"
					min={1}
					max={100}
					bind:value={editScheduleRetention}
					disabled={editingSchedule}
				/>
			</div>

			<div class="flex items-center justify-between rounded-md border p-3">
				<div>
					<Label>Active</Label>
					<p class="text-xs text-muted-foreground">Enable or disable this schedule</p>
				</div>
				{#if editScheduleActive}
					<Button
						variant="outline"
						size="sm"
						onclick={() => (editScheduleActive = false)}
						disabled={editingSchedule}
					>
						Enabled
					</Button>
				{:else}
					<Button
						variant="outline"
						size="sm"
						class="text-muted-foreground"
						onclick={() => (editScheduleActive = true)}
						disabled={editingSchedule}
					>
						Disabled
					</Button>
				{/if}
			</div>

			<div class="flex items-center justify-between rounded-md border p-3">
				<div>
					<Label>Enable Incremental</Label>
					<p class="text-xs text-muted-foreground">Run incremental backups between full backups</p>
				</div>
				<Switch
					checked={editSchedIncremental}
					onCheckedChange={(v) => (editSchedIncremental = v)}
					disabled={editingSchedule}
				/>
			</div>

			{#if editSchedIncremental}
				<div class="space-y-2">
					<Label>Full Backup Frequency</Label>
					<Select.Root type="single" bind:value={editSchedFullFrequency}>
						<Select.Trigger class="w-full" disabled={editingSchedule}>
							{fullFrequencyLabels[editSchedFullFrequency] ?? capitalize(editSchedFullFrequency)}
						</Select.Trigger>
						<Select.Content>
							<Select.Item value="daily">Daily</Select.Item>
							<Select.Item value="weekly">Weekly</Select.Item>
							<Select.Item value="biweekly">Biweekly</Select.Item>
							<Select.Item value="monthly">Monthly</Select.Item>
						</Select.Content>
					</Select.Root>
					<p class="text-xs text-muted-foreground">
						How often a full backup is created. Incremental backups run on the normal schedule between full backups.
					</p>
				</div>
			{/if}

			<RemoteDestinationSelect {destinations} bind:value={editSchedDestination} disabled={editingSchedule} />
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (editScheduleDialogOpen = false)} disabled={editingSchedule}>
				Cancel
			</Button>
			<Button onclick={handleEditSchedule} disabled={editingSchedule}>
				{#if editingSchedule}
					<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
					Saving...
				{:else}
					Save Changes
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- ── Chain Restore Dialog (Incremental) ─────────────────────────────── -->
<Dialog.Root bind:open={showChainDialog}>
	<Dialog.Content class="sm:max-w-[500px]">
		<Dialog.Header>
			<Dialog.Title class="flex items-center gap-2">
				<Layers class="h-5 w-5" />
				Restore Incremental Backup Chain
			</Dialog.Title>
			<Dialog.Description>
				This will apply {chainBackups.length} backup{chainBackups.length === 1 ? '' : 's'} in order to restore your data. This will overwrite your current data and cannot be undone.
			</Dialog.Description>
		</Dialog.Header>
		<div class="py-4">
			<p class="mb-3 text-sm font-medium">Backups to apply:</p>
			<ol class="space-y-2">
				{#each chainBackups as cb, idx (cb.id)}
					<li class="flex items-center gap-3 rounded-md border p-2.5 text-sm">
						<span class="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-muted text-xs font-medium">
							{idx + 1}
						</span>
						<div class="min-w-0 flex-1">
							<span class="font-medium">{formatDateFull(cb.created_at)}</span>
						</div>
						{#if cb.backup_mode === 'incremental'}
							<Badge class="bg-amber-500/15 text-amber-700 hover:bg-amber-500/15 dark:text-amber-400 border-amber-500/20">
								Incr
							</Badge>
						{:else}
							<Badge variant="secondary">Full</Badge>
						{/if}
					</li>
				{/each}
			</ol>
		</div>
		<Dialog.Footer>
			<Button
				variant="outline"
				onclick={() => { showChainDialog = false; chainRestoreId = ''; chainBackups = []; }}
				disabled={restoringChain}
			>
				Cancel
			</Button>
			<Button onclick={handleChainRestore} disabled={restoringChain}>
				{#if restoringChain}
					<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
					Restoring...
				{:else}
					Restore Chain
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- ── Restore Confirmation ────────────────────────────────────────────── -->
<ConfirmDialog
	bind:open={restoreDialogOpen}
	title="Restore Backup"
	description="Are you sure you want to restore this backup? This will overwrite your current data and cannot be undone. Any changes made since this backup was created will be lost."
	confirmLabel="Restore Backup"
	onConfirm={handleRestore}
/>

<!-- ── Delete Backup Confirmation ──────────────────────────────────────── -->
<ConfirmDialog
	bind:open={deleteBackupDialogOpen}
	title="Delete Backup"
	description="Are you sure you want to permanently delete this backup? This action cannot be undone."
	confirmLabel="Delete Backup"
	onConfirm={handleDeleteBackup}
/>

<!-- ── Delete Schedule Confirmation ────────────────────────────────────── -->
<ConfirmDialog
	bind:open={deleteScheduleDialogOpen}
	title="Delete Schedule"
	description="Are you sure you want to delete this backup schedule? Existing backups will not be affected."
	confirmLabel="Delete Schedule"
	onConfirm={handleDeleteSchedule}
/>
