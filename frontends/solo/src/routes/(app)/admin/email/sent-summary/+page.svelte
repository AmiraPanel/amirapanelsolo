<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { Send, RefreshCw } from '@lucide/svelte';
	import { emailAdminApi, type SentSummary } from '$lib/api/email-admin';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Select from '$lib/components/ui/select';
	import * as Tooltip from '$lib/components/ui/tooltip';

	let loading = $state(true);
	let entries = $state<SentSummary[]>([]);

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

	let totalSent = $derived(entries.reduce((sum, e) => sum + e.total_sent, 0));
	let totalBounced = $derived(entries.reduce((sum, e) => sum + e.total_bounced, 0));
	let totalDeferred = $derived(entries.reduce((sum, e) => sum + e.total_deferred, 0));

	onMount(async () => {
		await loadSummary();
	});

	async function loadSummary() {
		loading = true;
		try {
			entries = await emailAdminApi.getSentSummary({
				hours: Number(timeRange),
				limit
			});
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load sent summary');
		} finally {
			loading = false;
		}
	}
</script>

<svelte:head>
	<title>Sent Summary - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader title="Sent Summary" description="Per-sender delivery statistics.">
		{#snippet actions()}
			<Button variant="outline" size="sm" onclick={loadSummary}>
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
							loadSummary();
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
				<Button onclick={loadSummary}>Apply</Button>
			</div>
		</Card.Content>
	</Card.Root>

	{#if loading}
		<div class="grid gap-4 sm:grid-cols-3">
			<Skeleton class="h-24 w-full" />
			<Skeleton class="h-24 w-full" />
			<Skeleton class="h-24 w-full" />
		</div>
		<Skeleton class="h-64 w-full" />
	{:else}
		<!-- Summary Stats -->
		<div class="grid gap-4 sm:grid-cols-3">
			<Card.Root>
				<Card.Content>
					<p class="text-sm font-medium text-muted-foreground">Total Sent</p>
					<p class="text-2xl font-bold">{totalSent.toLocaleString()}</p>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content>
					<p class="text-sm font-medium text-muted-foreground">Total Bounced</p>
					<p class="text-2xl font-bold text-destructive">{totalBounced.toLocaleString()}</p>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content>
					<p class="text-sm font-medium text-muted-foreground">Total Deferred</p>
					<p class="text-2xl font-bold text-yellow-500">{totalDeferred.toLocaleString()}</p>
				</Card.Content>
			</Card.Root>
		</div>

		{#if entries.length === 0}
			<EmptyState
				icon={Send}
				title="No sent messages"
				description="No sent message activity in the selected time range."
			/>
		{:else}
			<Card.Root>
				<Card.Header>
					<Card.Title>
						{entries.length} sender{entries.length !== 1 ? 's' : ''}
					</Card.Title>
				</Card.Header>
				<Card.Content>
					<div class="rounded-md border overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Sender</Table.Head>
									<Table.Head class="text-right">Sent</Table.Head>
									<Table.Head class="text-right">Bounced</Table.Head>
									<Table.Head class="text-right">Deferred</Table.Head>
									<Table.Head class="text-right">Recipients</Table.Head>
									<Table.Head>Last Sent</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each entries as entry, i (i)}
									<Table.Row>
										<Table.Cell class="font-mono text-sm max-w-[250px] truncate">
											{entry.sender}
										</Table.Cell>
										<Table.Cell class="text-right tabular-nums">
											<Badge variant="default">{entry.total_sent}</Badge>
										</Table.Cell>
										<Table.Cell class="text-right tabular-nums">
											{#if entry.total_bounced > 0}
												<Badge variant="destructive">{entry.total_bounced}</Badge>
											{:else}
												<span class="text-sm text-muted-foreground">0</span>
											{/if}
										</Table.Cell>
										<Table.Cell class="text-right tabular-nums">
											{#if entry.total_deferred > 0}
												<Badge variant="secondary">{entry.total_deferred}</Badge>
											{:else}
												<span class="text-sm text-muted-foreground">0</span>
											{/if}
										</Table.Cell>
										<Table.Cell class="text-right">
											{#if entry.recipients.length > 0}
												<Tooltip.Root>
													<Tooltip.Trigger>
														<span class="cursor-help border-b border-dashed border-muted-foreground text-sm">
															{entry.recipients.length}
														</span>
													</Tooltip.Trigger>
													<Tooltip.Content>
														<div class="max-w-xs space-y-0.5">
															{#each entry.recipients.slice(0, 20) as r}
																<p class="text-xs">{r}</p>
															{/each}
															{#if entry.recipients.length > 20}
																<p class="text-xs text-muted-foreground">
																	...and {entry.recipients.length - 20} more
																</p>
															{/if}
														</div>
													</Tooltip.Content>
												</Tooltip.Root>
											{:else}
												<span class="text-sm text-muted-foreground">0</span>
											{/if}
										</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground whitespace-nowrap">
											{entry.last_sent}
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
				</Card.Content>
			</Card.Root>
		{/if}
	{/if}
</div>
