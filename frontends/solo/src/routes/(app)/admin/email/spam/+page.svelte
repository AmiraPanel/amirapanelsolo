<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { ShieldAlert, Mail, ShieldCheck, ShieldX, BarChart3 } from '@lucide/svelte';
	import { emailAdminApi, type RspamdStats } from '$lib/api/email-admin';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';

	let loading = $state(true);
	let stats = $state<RspamdStats | null>(null);
	let greylisting = $state<Record<string, unknown> | null>(null);

	onMount(async () => {
		try {
			const [statsData, greyData] = await Promise.all([
				emailAdminApi.getSpamStats(),
				emailAdminApi.getGreylisting()
			]);
			stats = statsData;
			greylisting = greyData;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load spam stats');
		} finally {
			loading = false;
		}
	});

	function formatNumber(n: number): string {
		if (n >= 1000000) return `${(n / 1000000).toFixed(1)}M`;
		if (n >= 1000) return `${(n / 1000).toFixed(1)}K`;
		return String(n);
	}

	let spamRate = $derived(
		stats && stats.scanned > 0
			? ((stats.spam_count / stats.scanned) * 100).toFixed(1)
			: '0'
	);
</script>

<svelte:head>
	<title>Spam & Filters - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Spam & Filters"
		description="Rspamd spam filtering statistics and configuration."
	/>

	{#if loading}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			{#each Array(4) as _, i (i)}
				<Skeleton class="h-24 w-full" />
			{/each}
		</div>
		<Skeleton class="h-48 w-full" />
	{:else if stats}
		<!-- Stats Cards -->
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-primary/10 p-2">
						<Mail class="h-5 w-5 text-primary" />
					</div>
					<div>
						<p class="text-2xl font-bold">{formatNumber(stats.scanned)}</p>
						<p class="text-sm text-muted-foreground">Total Scanned</p>
					</div>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-red-500/10 p-2">
						<ShieldX class="h-5 w-5 text-red-500" />
					</div>
					<div>
						<p class="text-2xl font-bold">{formatNumber(stats.spam_count)}</p>
						<p class="text-sm text-muted-foreground">Spam Detected</p>
					</div>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-emerald-500/10 p-2">
						<ShieldCheck class="h-5 w-5 text-emerald-500" />
					</div>
					<div>
						<p class="text-2xl font-bold">{formatNumber(stats.ham_count)}</p>
						<p class="text-sm text-muted-foreground">Ham (Clean)</p>
					</div>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-amber-500/10 p-2">
						<BarChart3 class="h-5 w-5 text-amber-500" />
					</div>
					<div>
						<p class="text-2xl font-bold">{spamRate}%</p>
						<p class="text-sm text-muted-foreground">Spam Rate</p>
					</div>
				</Card.Content>
			</Card.Root>
		</div>

		<div class="grid gap-6 lg:grid-cols-2">
			<!-- Actions Breakdown -->
			<Card.Root>
				<Card.Header>
					<Card.Title>Actions Breakdown</Card.Title>
					<Card.Description>How Rspamd classified scanned messages</Card.Description>
				</Card.Header>
				<Card.Content>
					{#if stats.actions && typeof stats.actions === 'object'}
						<div class="space-y-3">
							{#each Object.entries(stats.actions) as [action, count]}
								{@const total = stats.scanned || 1}
								{@const pct = ((Number(count) / total) * 100).toFixed(1)}
								<div class="flex items-center justify-between">
									<div class="flex items-center gap-2">
										<Badge
											variant={action === 'reject'
												? 'destructive'
												: action === 'no action'
													? 'default'
													: 'secondary'}
										>
											{action}
										</Badge>
									</div>
									<span class="text-sm text-muted-foreground">
										{formatNumber(Number(count))} ({pct}%)
									</span>
								</div>
							{/each}
						</div>
					{:else}
						<p class="text-sm text-muted-foreground">No actions data available</p>
					{/if}
				</Card.Content>
			</Card.Root>

			<!-- Greylisting Status -->
			<Card.Root>
				<Card.Header>
					<Card.Title>Greylisting</Card.Title>
					<Card.Description>Greylisting delays first-time senders to reduce spam</Card.Description>
				</Card.Header>
				<Card.Content>
					{#if greylisting}
						<div class="space-y-3">
							{#each Object.entries(greylisting) as [key, value]}
								<div class="flex items-center justify-between text-sm">
									<span class="font-medium capitalize">{key.replace(/_/g, ' ')}</span>
									<span class="text-muted-foreground">{String(value)}</span>
								</div>
							{/each}
						</div>
					{:else}
						<p class="text-sm text-muted-foreground">Greylisting data unavailable</p>
					{/if}
				</Card.Content>
			</Card.Root>
		</div>
	{:else}
		<Card.Root>
			<Card.Content class="py-8 text-center">
				<ShieldAlert class="mx-auto h-12 w-12 text-muted-foreground" />
				<p class="mt-2 text-muted-foreground">
					Unable to connect to Rspamd. Make sure the service is running.
				</p>
			</Card.Content>
		</Card.Root>
	{/if}
</div>
