<script lang="ts">
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { Clock, Plus, Pencil, Trash2, Power, PowerOff } from '@lucide/svelte';
	import { cronApi } from '$lib/api/cron';
	import type { CronJob } from '$lib/types';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import StatusBadge from '$lib/components/common/status-badge.svelte';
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

	let loading = $state(true);
	let jobs: CronJob[] = $state([]);
	let saving = $state(false);

	// Dialog state
	let dialogOpen = $state(false);
	let editingJob: CronJob | null = $state(null);
	let schedule = $state('');
	let command = $state('');
	let usePreset = $state(true);
	let selectedPreset = $state('');

	// Delete dialog
	let deleteDialogOpen = $state(false);
	let deletingJob: CronJob | null = $state(null);

	const presets = [
		{ value: '* * * * *', label: 'Every minute' },
		{ value: '*/5 * * * *', label: 'Every 5 minutes' },
		{ value: '*/15 * * * *', label: 'Every 15 minutes' },
		{ value: '*/30 * * * *', label: 'Every 30 minutes' },
		{ value: '0 * * * *', label: 'Every hour' },
		{ value: '0 */6 * * *', label: 'Every 6 hours' },
		{ value: '0 */12 * * *', label: 'Every 12 hours' },
		{ value: '0 0 * * *', label: 'Daily at midnight' },
		{ value: '0 0 * * 0', label: 'Weekly (Sunday midnight)' },
		{ value: '0 0 1 * *', label: 'Monthly (1st at midnight)' }
	];

	onMount(async () => {
		await loadJobs();
	});

	async function loadJobs() {
		try {
			jobs = await cronApi.list();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load cron jobs');
		} finally {
			loading = false;
		}
	}

	function openCreateDialog() {
		editingJob = null;
		schedule = '';
		command = '';
		usePreset = true;
		selectedPreset = '';
		dialogOpen = true;
	}

	function openEditDialog(job: CronJob) {
		editingJob = job;
		command = job.command;
		const matchedPreset = presets.find((p) => p.value === job.schedule);
		if (matchedPreset) {
			usePreset = true;
			selectedPreset = matchedPreset.value;
			schedule = matchedPreset.value;
		} else {
			usePreset = false;
			schedule = job.schedule;
			selectedPreset = '';
		}
		dialogOpen = true;
	}

	async function handleSave() {
		const finalSchedule = usePreset ? selectedPreset : schedule;
		if (!finalSchedule.trim()) {
			toast.error('Schedule is required');
			return;
		}
		if (!command.trim()) {
			toast.error('Command is required');
			return;
		}
		saving = true;
		try {
			if (editingJob) {
				await cronApi.update(editingJob.id, { schedule: finalSchedule, command });
				toast.success('Cron job updated');
			} else {
				await cronApi.create({ schedule: finalSchedule, command });
				toast.success('Cron job created');
			}
			dialogOpen = false;
			await loadJobs();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to save cron job');
		} finally {
			saving = false;
		}
	}

	async function toggleEnabled(job: CronJob) {
		try {
			await cronApi.update(job.id, { is_enabled: !job.is_enabled });
			toast.success(job.is_enabled ? 'Cron job disabled' : 'Cron job enabled');
			await loadJobs();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to toggle cron job');
		}
	}

	function confirmDelete(job: CronJob) {
		deletingJob = job;
		deleteDialogOpen = true;
	}

	async function handleDelete() {
		if (!deletingJob) return;
		try {
			await cronApi.delete(deletingJob.id);
			toast.success('Cron job deleted');
			deleteDialogOpen = false;
			deletingJob = null;
			await loadJobs();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete cron job');
			// Rethrow so <ConfirmDialog> keeps the dialog open on failure —
			// it only closes when onConfirm resolves.
			throw err;
		}
	}

	function describeSchedule(expr: string): string {
		const preset = presets.find((p) => p.value === expr);
		if (preset) return preset.label;
		return expr;
	}

	function formatDate(dateStr: string | null): string {
		if (!dateStr) return '-';
		return new Date(dateStr).toLocaleString();
	}
</script>

<svelte:head>
	<title>{pageTitle('Cron Jobs', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader title="Cron Jobs" description="Schedule recurring tasks to run automatically.">
		{#snippet actions()}
			<Button onclick={openCreateDialog}>
				<Plus class="mr-2 h-4 w-4" />
				Add Cron Job
			</Button>
		{/snippet}
	</PageHeader>

	{#if loading}
		<Skeleton class="h-64 w-full" />
	{:else if jobs.length === 0}
		<EmptyState
			icon={Clock}
			title="No cron jobs"
			description="Create a cron job to schedule recurring tasks."
		>
			{#snippet actions()}
				<Button onclick={openCreateDialog}>
					<Plus class="mr-2 h-4 w-4" />
					Add Cron Job
				</Button>
			{/snippet}
		</EmptyState>
	{:else}
		<Card.Root>
			<Card.Header>
				<Card.Title>Scheduled Tasks</Card.Title>
				<Card.Description>{jobs.length} cron job{jobs.length !== 1 ? 's' : ''} configured</Card.Description>
			</Card.Header>
			<Card.Content>
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Schedule</Table.Head>
								<Table.Head>Command</Table.Head>
								<Table.Head>Enabled</Table.Head>
								<Table.Head>Last Run</Table.Head>
								<Table.Head>Status</Table.Head>
								<Table.Head class="w-[150px]">Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each jobs as job (job.id)}
								<Table.Row class={job.is_enabled ? '' : 'opacity-60'}>
									<Table.Cell>
										<div>
											<p class="text-sm font-medium">{describeSchedule(job.schedule)}</p>
											<p class="font-mono text-xs text-muted-foreground">{job.schedule}</p>
										</div>
									</Table.Cell>
									<Table.Cell class="max-w-xs whitespace-normal">
										<code class="text-sm break-all">{job.command}</code>
									</Table.Cell>
									<Table.Cell>
										<Switch checked={job.is_enabled} onCheckedChange={() => toggleEnabled(job)} />
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{formatDate(job.last_run)}
									</Table.Cell>
									<Table.Cell>
										{#if job.last_status}
											<StatusBadge status={job.last_status} />
										{:else}
											<span class="text-sm text-muted-foreground">-</span>
										{/if}
									</Table.Cell>
									<Table.Cell>
										<div class="flex items-center gap-1">
											<Button variant="ghost" size="icon" onclick={() => openEditDialog(job)}>
												<Pencil class="h-4 w-4" />
											</Button>
											<Button
												variant="ghost"
												size="icon"
												class="text-destructive"
												onclick={() => confirmDelete(job)}
											>
												<Trash2 class="h-4 w-4" />
											</Button>
										</div>
									</Table.Cell>
								</Table.Row>
							{/each}
						</Table.Body>
					</Table.Root>
				</div>
			</Card.Content>
		</Card.Root>
	{/if}
</div>

<!-- Create/Edit Dialog -->
<Dialog.Root bind:open={dialogOpen}>
	<Dialog.Content class="sm:max-w-lg">
		<Dialog.Header>
			<Dialog.Title>{editingJob ? 'Edit Cron Job' : 'Create Cron Job'}</Dialog.Title>
			<Dialog.Description>
				{editingJob ? 'Update the schedule or command for this cron job.' : 'Set up a new scheduled task.'}
			</Dialog.Description>
		</Dialog.Header>

		<div class="space-y-4 py-4">
			<!-- Schedule mode selector -->
			<div class="flex items-center gap-4">
				<Button
					variant={usePreset ? 'default' : 'outline'}
					size="sm"
					onclick={() => (usePreset = true)}
				>
					Preset
				</Button>
				<Button
					variant={!usePreset ? 'default' : 'outline'}
					size="sm"
					onclick={() => (usePreset = false)}
				>
					Custom
				</Button>
			</div>

			{#if usePreset}
				<div class="space-y-2">
					<Label>Schedule Preset</Label>
					<Select.Root
						type="single"
						value={selectedPreset}
						onValueChange={(v) => {
							selectedPreset = v;
							schedule = v;
						}}
					>
						<Select.Trigger>
							{presets.find((p) => p.value === selectedPreset)?.label ?? 'Select a schedule...'}
						</Select.Trigger>
						<Select.Content>
							{#each presets as preset (preset.value)}
								<Select.Item value={preset.value} label={preset.label}>
									{preset.label}
									<span class="ml-2 font-mono text-xs text-muted-foreground">{preset.value}</span>
								</Select.Item>
							{/each}
						</Select.Content>
					</Select.Root>
				</div>
			{:else}
				<div class="space-y-2">
					<Label for="cron-schedule">Cron Expression</Label>
					<Input
						id="cron-schedule"
						placeholder="*/5 * * * *"
						bind:value={schedule}
						class="font-mono"
					/>
					<p class="text-xs text-muted-foreground">
						Format: minute hour day month weekday (e.g. 0 2 * * * = daily at 2:00 AM)
					</p>
				</div>
			{/if}

			<div class="space-y-2">
				<Label for="cron-command">Command</Label>
				<Input
					id="cron-command"
					placeholder="/usr/bin/php /home/user/script.php"
					bind:value={command}
				/>
				<p class="text-xs text-muted-foreground">
					Full path to the command or script to execute.
				</p>
			</div>
		</div>

		<Dialog.Footer>
			<Button variant="outline" onclick={() => (dialogOpen = false)}>Cancel</Button>
			<Button onclick={handleSave} disabled={saving}>
				{saving ? 'Saving...' : editingJob ? 'Update' : 'Create'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Delete Confirmation -->
<ConfirmDialog
	bind:open={deleteDialogOpen}
	title="Delete Cron Job"
	description="Are you sure you want to delete this cron job? This action cannot be undone."
	confirmLabel="Delete"
	onConfirm={handleDelete}
/>
