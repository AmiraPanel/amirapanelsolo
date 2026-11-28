<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { Inbox, RefreshCw, Trash2, Send, AlertTriangle } from '@lucide/svelte';
	import { emailAdminApi, type QueueEntry } from '$lib/api/email-admin';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Switch } from '$lib/components/ui/switch';
	import { Label } from '$lib/components/ui/label';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';

	let loading = $state(true);
	let entries = $state<QueueEntry[]>([]);
	let autoRefresh = $state(false);
	let refreshInterval: ReturnType<typeof setInterval> | null = $state(null);
	let purgeOpen = $state(false);

	onMount(() => {
		loadQueue();
		return () => {
			if (refreshInterval) clearInterval(refreshInterval);
		};
	});

	async function loadQueue() {
		try {
			entries = await emailAdminApi.listQueue();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load mail queue');
		} finally {
			loading = false;
		}
	}

	function toggleAutoRefresh(enabled: boolean) {
		autoRefresh = enabled;
		if (refreshInterval) {
			clearInterval(refreshInterval);
			refreshInterval = null;
		}
		if (enabled) {
			refreshInterval = setInterval(loadQueue, 10000);
		}
	}

	async function handleFlush() {
		try {
			await emailAdminApi.flushQueue();
			toast.success('Queue flushed — delivery retry triggered');
			await loadQueue();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to flush queue');
		}
	}

	async function handleDelete(queueId: string) {
		try {
			await emailAdminApi.deleteQueueEntry(queueId);
			toast.success(`Entry ${queueId} deleted`);
			entries = entries.filter((e) => e.queue_id !== queueId);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete entry');
		}
	}

	async function handlePurge() {
		try {
			await emailAdminApi.purgeQueue();
			toast.success('All queue entries purged');
			entries = [];
			purgeOpen = false;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to purge queue');
		}
	}

	function formatSize(bytes: number): string {
		if (bytes < 1024) return `${bytes} B`;
		if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
		return `${(bytes / 1048576).toFixed(1)} MB`;
	}

	function getStatusColor(status: string): 'default' | 'secondary' | 'outline' | 'destructive' {
		switch (status) {
			case 'active':
				return 'default';
			case 'deferred':
				return 'secondary';
			case 'hold':
				return 'destructive';
			default:
				return 'outline';
		}
	}
</script>

<svelte:head>
	<title>Mail Queue - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader title="Mail Queue" description="View and manage the Postfix mail queue.">
		{#snippet actions()}
			<div class="flex items-center gap-3">
				<div class="flex items-center gap-2">
					<Switch
						checked={autoRefresh}
						onCheckedChange={toggleAutoRefresh}
						id="auto-refresh"
					/>
					<Label for="auto-refresh" class="text-sm">Auto-refresh</Label>
				</div>
				<Button variant="outline" size="sm" onclick={loadQueue}>
					<RefreshCw class="mr-1.5 h-3.5 w-3.5" />
					Refresh
				</Button>
				{#if entries.length > 0}
					<Button variant="outline" size="sm" onclick={handleFlush}>
						<Send class="mr-1.5 h-3.5 w-3.5" />
						Flush All
					</Button>
					<Button variant="destructive" size="sm" onclick={() => (purgeOpen = true)}>
						<Trash2 class="mr-1.5 h-3.5 w-3.5" />
						Purge All
					</Button>
				{/if}
			</div>
		{/snippet}
	</PageHeader>

	{#if loading}
		<Skeleton class="h-64 w-full" />
	{:else if entries.length === 0}
		<EmptyState icon={Inbox} title="Queue is empty" description="No messages in the mail queue." />
	{:else}
		<Card.Root>
			<Card.Header>
				<Card.Title>{entries.length} message{entries.length !== 1 ? 's' : ''} in queue</Card.Title>
			</Card.Header>
			<Card.Content>
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Queue ID</Table.Head>
								<Table.Head>Sender</Table.Head>
								<Table.Head>Recipients</Table.Head>
								<Table.Head>Size</Table.Head>
								<Table.Head>Status</Table.Head>
								<Table.Head>Reason</Table.Head>
								<Table.Head class="w-[80px]">Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each entries as entry (entry.queue_id)}
								<Table.Row>
									<Table.Cell class="font-mono text-sm">{entry.queue_id}</Table.Cell>
									<Table.Cell class="text-sm">{entry.sender || '<>'}</Table.Cell>
									<Table.Cell class="text-sm max-w-xs truncate">
										{entry.recipients.join(', ')}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{formatSize(entry.size)}
									</Table.Cell>
									<Table.Cell>
										<Badge variant={getStatusColor(entry.status)}>{entry.status}</Badge>
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground max-w-xs truncate">
										{entry.reason ?? '-'}
									</Table.Cell>
									<Table.Cell>
										<Button
											variant="ghost"
											size="icon"
											class="text-destructive"
											onclick={() => handleDelete(entry.queue_id)}
										>
											<Trash2 class="h-4 w-4" />
										</Button>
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

<ConfirmDialog
	bind:open={purgeOpen}
	title="Purge Mail Queue"
	description="Are you sure you want to delete ALL messages from the mail queue? This action cannot be undone."
	confirmLabel="Purge All"
	onConfirm={handlePurge}
/>
