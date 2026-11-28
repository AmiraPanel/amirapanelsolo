<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { Users, RefreshCw } from '@lucide/svelte';
	import { emailAdminApi, type RelayerEntry } from '$lib/api/email-admin';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Select from '$lib/components/ui/select';

	let loading = $state(true);
	let entries = $state<RelayerEntry[]>([]);

	let timeRange = $state('24');
	let limit = $state(50);

	const timeRangeOptions = [
		{ value: '1', label: '1 hour' },
		{ value: '6', label: '6 hours' },
		{ value: '24', label: '24 hours' },
		{ value: '48', label: '48 hours' },
		{ value: '168', label: '7 days' }
	];

	let timeRangeLabel = $derived(
		timeRangeOptions.find((o) => o.value === timeRange)?.label ?? '24 hours'
	);

	onMount(async () => {
		await loadRelayers();
	});

	async function loadRelayers() {
		loading = true;
		try {
			entries = await emailAdminApi.listRelayers({
				hours: Number(timeRange),
				limit
			});
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load relayers');
		} finally {
			loading = false;
		}
	}
</script>

<svelte:head>
	<title>Relayers - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader title="Relayers" description="SASL-authenticated relay users and their activity.">
		{#snippet actions()}
			<Button variant="outline" size="sm" onclick={loadRelayers}>
				<RefreshCw class="mr-1.5 h-3.5 w-3.5" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	<!-- Filters -->
	<Card.Root>
		<Card.Content>
			<div class="flex flex-wrap items-end gap-4">
				<div class="space-y-2 min-w-[150px]">
					<Label>Time Range</Label>
					<Select.Root
						type="single"
						value={timeRange}
						onValueChange={(v) => {
							timeRange = v;
							loadRelayers();
						}}
					>
						<Select.Trigger>
							{timeRangeLabel}
						</Select.Trigger>
						<Select.Content>
							{#each timeRangeOptions as option (option.value)}
								<Select.Item value={option.value} label={option.label}>
									{option.label}
								</Select.Item>
							{/each}
						</Select.Content>
					</Select.Root>
				</div>
				<div class="space-y-2 w-[100px]">
					<Label for="limit">Limit</Label>
					<Input id="limit" type="number" min={1} max={500} bind:value={limit} />
				</div>
				<Button onclick={loadRelayers}>Apply</Button>
			</div>
		</Card.Content>
	</Card.Root>

	{#if loading}
		<Skeleton class="h-64 w-full" />
	{:else if entries.length === 0}
		<EmptyState
			icon={Users}
			title="No relayers found"
			description="No SASL-authenticated relay activity in the selected time range."
		/>
	{:else}
		<Card.Root>
			<Card.Header>
				<Card.Title>
					{entries.length} relayer{entries.length !== 1 ? 's' : ''}
				</Card.Title>
			</Card.Header>
			<Card.Content>
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Username</Table.Head>
								<Table.Head class="text-right">Messages</Table.Head>
								<Table.Head>Last Seen</Table.Head>
								<Table.Head>Source IPs</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each entries as entry, i (i)}
								<Table.Row>
									<Table.Cell class="font-mono text-sm">
										{entry.sasl_username}
									</Table.Cell>
									<Table.Cell class="text-right font-medium tabular-nums">
										{entry.message_count.toLocaleString()}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground whitespace-nowrap">
										{entry.last_seen}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground max-w-xs truncate">
										{entry.source_ips.join(', ') || '-'}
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
