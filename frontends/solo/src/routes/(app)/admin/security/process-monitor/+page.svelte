<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { securityApi } from '$lib/api/security';
	import type { SuspiciousProcess } from '$lib/types';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import {
		Activity,
		RefreshCw,
		Skull,
		ShieldCheck,
		AlertTriangle
	} from '@lucide/svelte';

	let loading = $state(true);
	let processes = $state<SuspiciousProcess[]>([]);
	let autoRefresh = $state(true);
	let refreshInterval: ReturnType<typeof setInterval> | null = null;

	// Kill process
	let killOpen = $state(false);
	let killingPid = $state<number | null>(null);

	async function loadProcesses() {
		try {
			processes = await securityApi.suspiciousProcesses();
		} catch (err) {
			toast.error('Failed to load suspicious processes', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	function openKill(pid: number) {
		killingPid = pid;
		killOpen = true;
	}

	async function handleKill() {
		if (killingPid === null) return;
		try {
			await securityApi.killProcess(killingPid);
			toast.success(`Process ${killingPid} killed`);
			killOpen = false;
			await loadProcesses();
		} catch (err) {
			toast.error('Failed to kill process', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	onMount(() => {
		loadProcesses();
		refreshInterval = setInterval(loadProcesses, 15000);
		return () => {
			if (refreshInterval) clearInterval(refreshInterval);
		};
	});

	function formatDate(d: string): string {
		return new Date(d).toLocaleString();
	}
</script>

<svelte:head>
	<title>Process Monitor - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Process Monitor"
		description="Monitor and manage suspicious processes (auto-refreshes every 15s)"
	>
		{#snippet actions()}
			<Button variant="outline" onclick={loadProcesses} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	<Card.Root>
		<Card.Header>
			<div class="flex items-center justify-between">
				<div>
					<Card.Title>Suspicious Processes</Card.Title>
					<Card.Description>
						Processes flagged for suspicious behavior. {processes.length} found.
					</Card.Description>
				</div>
				{#if processes.length === 0 && !loading}
					<Badge class="bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/20">
						All Clear
					</Badge>
				{/if}
			</div>
		</Card.Header>
		<Card.Content>
			{#if loading}
				<div class="space-y-2">
					{#each Array(5) as _, i (i)}
						<Skeleton class="h-12 w-full" />
					{/each}
				</div>
			{:else if processes.length === 0}
				<EmptyState
					icon={ShieldCheck}
					title="No suspicious processes"
					description="No suspicious processes are currently running on the server."
				/>
			{:else}
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>PID</Table.Head>
								<Table.Head>User</Table.Head>
								<Table.Head>Command</Table.Head>
								<Table.Head>CPU %</Table.Head>
								<Table.Head>MEM %</Table.Head>
								<Table.Head>Reason</Table.Head>
								<Table.Head>Detected</Table.Head>
								<Table.Head>Action Taken</Table.Head>
								<Table.Head>Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each processes as proc (proc.id)}
								<Table.Row>
									<Table.Cell class="font-mono text-sm">{proc.pid}</Table.Cell>
									<Table.Cell class="text-sm">{proc.user_name ?? '--'}</Table.Cell>
									<Table.Cell class="max-w-[250px] truncate font-mono text-sm" title={proc.command}>
										{proc.command}
									</Table.Cell>
									<Table.Cell class={`text-sm ${proc.cpu_pct !== null && proc.cpu_pct > 80 ? 'text-red-500' : ''}`}>
										{proc.cpu_pct !== null ? `${proc.cpu_pct.toFixed(1)}%` : '--'}
									</Table.Cell>
									<Table.Cell class={`text-sm ${proc.mem_pct !== null && proc.mem_pct > 80 ? 'text-red-500' : ''}`}>
										{proc.mem_pct !== null ? `${proc.mem_pct.toFixed(1)}%` : '--'}
									</Table.Cell>
									<Table.Cell>
										<Badge class="bg-yellow-500/15 text-yellow-700 dark:text-yellow-400 border-yellow-500/20">
											{proc.reason}
										</Badge>
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground whitespace-nowrap">
										{formatDate(proc.detected_at)}
									</Table.Cell>
									<Table.Cell class="text-sm">
										{proc.action_taken ?? 'None'}
									</Table.Cell>
									<Table.Cell>
										<Button
											variant="ghost"
											size="icon"
											class="h-8 w-8 text-destructive hover:text-destructive"
											onclick={() => openKill(proc.pid)}
										>
											<Skull class="h-4 w-4" />
											<span class="sr-only">Kill process {proc.pid}</span>
										</Button>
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

<!-- Kill Process Confirmation -->
<ConfirmDialog
	bind:open={killOpen}
	title="Kill Process"
	description="Are you sure you want to kill process {killingPid}? This will immediately terminate the process."
	confirmLabel="Kill Process"
	onConfirm={handleKill}
/>
