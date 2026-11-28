<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { BarChart3, RefreshCw } from '@lucide/svelte';
	import { emailAdminApi, type MailStatistics } from '$lib/api/email-admin';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Select from '$lib/components/ui/select';

	let loading = $state(true);
	let stats = $state<MailStatistics | null>(null);

	let timeRange = $state('24');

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

	let maxHourlyTotal = $derived.by(() => {
		if (!stats) return 1;
		let max = 1;
		for (const h of stats.hourly_breakdown) {
			const total = h.sent + h.bounced + h.deferred;
			if (total > max) max = total;
		}
		return max;
	});

	onMount(async () => {
		await loadStats();
	});

	async function loadStats() {
		loading = true;
		try {
			stats = await emailAdminApi.getStatistics({ hours: Number(timeRange) });
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load statistics');
		} finally {
			loading = false;
		}
	}
</script>

<svelte:head>
	<title>Mail Statistics - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader title="Mail Statistics" description="Comprehensive mail delivery overview.">
		{#snippet actions()}
			<div class="flex items-end gap-3">
				<div class="space-y-1.5">
					<Label class="text-xs">Time Range</Label>
					<Select.Root
						type="single"
						value={timeRange}
						onValueChange={(v) => {
							timeRange = v;
							loadStats();
						}}
					>
						<Select.Trigger class="w-[130px]">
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
				<Button variant="outline" size="sm" onclick={loadStats}>
					<RefreshCw class="mr-1.5 h-3.5 w-3.5" />
					Refresh
				</Button>
			</div>
		{/snippet}
	</PageHeader>

	{#if loading}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			<Skeleton class="h-24 w-full" />
			<Skeleton class="h-24 w-full" />
			<Skeleton class="h-24 w-full" />
			<Skeleton class="h-24 w-full" />
		</div>
		<Skeleton class="h-64 w-full" />
	{:else if !stats}
		<EmptyState
			icon={BarChart3}
			title="No statistics available"
			description="Could not load mail statistics for the selected time range."
		/>
	{:else}
		<!-- Delivery Totals -->
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			<Card.Root>
				<Card.Content>
					<p class="text-sm font-medium text-muted-foreground">Total Sent</p>
					<p class="text-2xl font-bold text-green-500">{stats.totals.sent.toLocaleString()}</p>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content>
					<p class="text-sm font-medium text-muted-foreground">Bounced</p>
					<p class="text-2xl font-bold text-destructive">{stats.totals.bounced.toLocaleString()}</p>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content>
					<p class="text-sm font-medium text-muted-foreground">Deferred</p>
					<p class="text-2xl font-bold text-yellow-500">{stats.totals.deferred.toLocaleString()}</p>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content>
					<p class="text-sm font-medium text-muted-foreground">Rejected</p>
					<p class="text-2xl font-bold text-destructive">{stats.totals.rejected.toLocaleString()}</p>
				</Card.Content>
			</Card.Root>
		</div>

		<!-- Rspamd Stats -->
		{#if stats.rspamd}
			<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
				<Card.Root>
					<Card.Content>
						<p class="text-sm font-medium text-muted-foreground">Scanned</p>
						<p class="text-2xl font-bold">{stats.rspamd.scanned.toLocaleString()}</p>
					</Card.Content>
				</Card.Root>
				<Card.Root>
					<Card.Content>
						<p class="text-sm font-medium text-muted-foreground">Spam</p>
						<p class="text-2xl font-bold text-destructive">{stats.rspamd.spam.toLocaleString()}</p>
					</Card.Content>
				</Card.Root>
				<Card.Root>
					<Card.Content>
						<p class="text-sm font-medium text-muted-foreground">Ham</p>
						<p class="text-2xl font-bold text-green-500">{stats.rspamd.ham.toLocaleString()}</p>
					</Card.Content>
				</Card.Root>
				<Card.Root>
					<Card.Content>
						<p class="text-sm font-medium text-muted-foreground">Greylisted</p>
						<p class="text-2xl font-bold text-yellow-500">{stats.rspamd.greylist.toLocaleString()}</p>
					</Card.Content>
				</Card.Root>
			</div>
		{/if}

		<!-- Hourly Breakdown -->
		{#if stats.hourly_breakdown.length > 0}
			<Card.Root>
				<Card.Header>
					<Card.Title>Hourly Breakdown</Card.Title>
				</Card.Header>
				<Card.Content>
					<div class="rounded-md border overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head class="w-[120px]">Hour</Table.Head>
									<Table.Head class="text-right w-[80px]">Sent</Table.Head>
									<Table.Head class="text-right w-[80px]">Bounced</Table.Head>
									<Table.Head class="text-right w-[80px]">Deferred</Table.Head>
									<Table.Head>Distribution</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each stats.hourly_breakdown as row, i (i)}
									{@const total = row.sent + row.bounced + row.deferred}
									{@const sentPct = (row.sent / maxHourlyTotal) * 100}
									{@const bouncedPct = (row.bounced / maxHourlyTotal) * 100}
									{@const deferredPct = (row.deferred / maxHourlyTotal) * 100}
									<Table.Row>
										<Table.Cell class="text-sm font-mono text-muted-foreground">
											{row.hour}
										</Table.Cell>
										<Table.Cell class="text-right text-sm tabular-nums">
											{row.sent}
										</Table.Cell>
										<Table.Cell class="text-right text-sm tabular-nums">
											{row.bounced}
										</Table.Cell>
										<Table.Cell class="text-right text-sm tabular-nums">
											{row.deferred}
										</Table.Cell>
										<Table.Cell>
											{#if total > 0}
												<div class="flex h-4 items-center gap-px">
													{#if row.sent > 0}
														<div
															class="h-full rounded-l bg-green-500"
															style="width: {sentPct}%"
														></div>
													{/if}
													{#if row.bounced > 0}
														<div
															class="h-full bg-red-500"
															class:rounded-l={row.sent === 0}
															style="width: {bouncedPct}%"
														></div>
													{/if}
													{#if row.deferred > 0}
														<div
															class="h-full rounded-r bg-yellow-500"
															class:rounded-l={row.sent === 0 && row.bounced === 0}
															style="width: {deferredPct}%"
														></div>
													{/if}
												</div>
											{:else}
												<span class="text-xs text-muted-foreground">--</span>
											{/if}
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
					<!-- Legend -->
					<div class="mt-3 flex items-center gap-4 text-xs text-muted-foreground">
						<div class="flex items-center gap-1.5">
							<div class="h-2.5 w-2.5 rounded-sm bg-green-500"></div>
							Sent
						</div>
						<div class="flex items-center gap-1.5">
							<div class="h-2.5 w-2.5 rounded-sm bg-red-500"></div>
							Bounced
						</div>
						<div class="flex items-center gap-1.5">
							<div class="h-2.5 w-2.5 rounded-sm bg-yellow-500"></div>
							Deferred
						</div>
					</div>
				</Card.Content>
			</Card.Root>
		{/if}

		<!-- Top Senders & Recipients -->
		<div class="grid gap-4 lg:grid-cols-2">
			<!-- Top Senders -->
			<Card.Root>
				<Card.Header>
					<Card.Title>Top Senders</Card.Title>
				</Card.Header>
				<Card.Content>
					{#if stats.top_senders.length === 0}
						<p class="text-sm text-muted-foreground py-4 text-center">No sender data</p>
					{:else}
						<div class="rounded-md border overflow-x-auto">
							<Table.Root>
								<Table.Header>
									<Table.Row>
										<Table.Head>#</Table.Head>
										<Table.Head>Address</Table.Head>
										<Table.Head class="text-right">Count</Table.Head>
									</Table.Row>
								</Table.Header>
								<Table.Body>
									{#each stats.top_senders.slice(0, 20) as sender, i (i)}
										<Table.Row>
											<Table.Cell class="text-sm text-muted-foreground w-[40px]">
												{i + 1}
											</Table.Cell>
											<Table.Cell class="text-sm font-mono max-w-[250px] truncate">
												{sender.address}
											</Table.Cell>
											<Table.Cell class="text-right font-medium tabular-nums text-sm">
												{sender.count.toLocaleString()}
											</Table.Cell>
										</Table.Row>
									{/each}
								</Table.Body>
							</Table.Root>
						</div>
					{/if}
				</Card.Content>
			</Card.Root>

			<!-- Top Recipients -->
			<Card.Root>
				<Card.Header>
					<Card.Title>Top Recipients</Card.Title>
				</Card.Header>
				<Card.Content>
					{#if stats.top_recipients.length === 0}
						<p class="text-sm text-muted-foreground py-4 text-center">No recipient data</p>
					{:else}
						<div class="rounded-md border overflow-x-auto">
							<Table.Root>
								<Table.Header>
									<Table.Row>
										<Table.Head>#</Table.Head>
										<Table.Head>Address</Table.Head>
										<Table.Head class="text-right">Count</Table.Head>
									</Table.Row>
								</Table.Header>
								<Table.Body>
									{#each stats.top_recipients.slice(0, 20) as recipient, i (i)}
										<Table.Row>
											<Table.Cell class="text-sm text-muted-foreground w-[40px]">
												{i + 1}
											</Table.Cell>
											<Table.Cell class="text-sm font-mono max-w-[250px] truncate">
												{recipient.address}
											</Table.Cell>
											<Table.Cell class="text-right font-medium tabular-nums text-sm">
												{recipient.count.toLocaleString()}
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
	{/if}
</div>
