<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		Zap,
		HardDrive,
		FileStack,
		Shield,
		ShieldOff,
		Trash2,
		Loader2,
		ChevronDown,
		ChevronUp,
		RefreshCw
	} from '@lucide/svelte';
	import {
		cacheAdminApi,
		type ServerCacheStats,
		type AccountCacheUsage
	} from '$lib/api/cache';
	import { formatBytes } from '$lib/utils/format';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Switch } from '$lib/components/ui/switch';
	import { Label } from '$lib/components/ui/label';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';

	let loading = $state(true);
	let stats = $state<ServerCacheStats | null>(null);
	let usage = $state<AccountCacheUsage[]>([]);
	let purgeAllOpen = $state(false);
	let savingGlobal = $state(false);
	let expandedAccounts = $state<Set<string>>(new Set());

	// Global toggle state
	let publicEnabled = $state(false);
	let privateEnabled = $state(false);

	onMount(async () => {
		await loadData();
	});

	async function loadData() {
		loading = true;
		try {
			const [statsData, usageData] = await Promise.all([
				cacheAdminApi.getStats(),
				cacheAdminApi.getUsage()
			]);
			stats = statsData;
			usage = usageData;
			publicEnabled = statsData.public_cache_enabled;
			privateEnabled = statsData.private_cache_enabled;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load cache data');
		} finally {
			loading = false;
		}
	}

	async function handlePurgeAll() {
		try {
			await cacheAdminApi.purgeAll();
			toast.success('Server cache purged successfully');
			await loadData();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to purge cache');
		}
	}

	async function handleSaveGlobal() {
		savingGlobal = true;
		try {
			await cacheAdminApi.toggleGlobal({
				enable_public: publicEnabled,
				enable_private: privateEnabled
			});
			toast.success('Global cache settings updated');
			// Reload stats to reflect new state
			const newStats = await cacheAdminApi.getStats();
			stats = newStats;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update global settings');
		} finally {
			savingGlobal = false;
		}
	}

	function toggleAccount(accountId: string) {
		const next = new Set(expandedAccounts);
		if (next.has(accountId)) {
			next.delete(accountId);
		} else {
			next.add(accountId);
		}
		expandedAccounts = next;
	}

	function formatNumber(n: number): string {
		if (n >= 1000000) return `${(n / 1000000).toFixed(1)}M`;
		if (n >= 1000) return `${(n / 1000).toFixed(1)}K`;
		return String(n);
	}
</script>

<svelte:head>
	<title>Cache Management - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader title="Cache Management" description="Nginx cache server-wide management.">
		{#snippet actions()}
			<Button variant="outline" size="sm" onclick={loadData} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
			<Button variant="destructive" size="sm" onclick={() => (purgeAllOpen = true)}>
				<Trash2 class="mr-2 h-4 w-4" />
				Purge All Cache
			</Button>
		{/snippet}
	</PageHeader>

	{#if loading}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			{#each Array(4) as _, i (i)}
				<Skeleton class="h-24 w-full" />
			{/each}
		</div>
		<Skeleton class="h-48 w-full" />
		<Skeleton class="h-64 w-full" />
	{:else if stats}
		<!-- Stats Cards -->
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-blue-500/10 p-2">
						<HardDrive class="h-5 w-5 text-blue-500" />
					</div>
					<div>
						<p class="text-2xl font-bold">{formatBytes(stats.total_size_bytes)}</p>
						<p class="text-sm text-muted-foreground">Total Cache Size</p>
					</div>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-purple-500/10 p-2">
						<FileStack class="h-5 w-5 text-purple-500" />
					</div>
					<div>
						<p class="text-2xl font-bold">{formatNumber(stats.total_files)}</p>
						<p class="text-sm text-muted-foreground">Cached Files</p>
					</div>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-emerald-500/10 p-2">
						{#if stats.public_cache_enabled}
							<Shield class="h-5 w-5 text-emerald-500" />
						{:else}
							<ShieldOff class="h-5 w-5 text-emerald-500" />
						{/if}
					</div>
					<div>
						<Badge variant={stats.public_cache_enabled ? 'default' : 'secondary'}>
							{stats.public_cache_enabled ? 'Enabled' : 'Disabled'}
						</Badge>
						<p class="text-sm text-muted-foreground mt-1">Public Cache</p>
					</div>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-amber-500/10 p-2">
						{#if stats.private_cache_enabled}
							<Shield class="h-5 w-5 text-amber-500" />
						{:else}
							<ShieldOff class="h-5 w-5 text-amber-500" />
						{/if}
					</div>
					<div>
						<Badge variant={stats.private_cache_enabled ? 'default' : 'secondary'}>
							{stats.private_cache_enabled ? 'Enabled' : 'Disabled'}
						</Badge>
						<p class="text-sm text-muted-foreground mt-1">Private Cache</p>
					</div>
				</Card.Content>
			</Card.Root>
		</div>

		<!-- Global Settings -->
		<Card.Root>
			<Card.Header>
				<Card.Title>Global Cache Settings</Card.Title>
				<Card.Description>
					Enable or disable the Nginx cache module server-wide. Per-domain settings
					override these when configured.
				</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-4">
				<div class="flex items-center justify-between">
					<div>
						<Label for="public-cache">Enable Public Cache</Label>
						<p class="text-sm text-muted-foreground">
							Cache publicly accessible responses for all virtual hosts.
						</p>
					</div>
					<Switch id="public-cache" bind:checked={publicEnabled} />
				</div>
				<div class="flex items-center justify-between">
					<div>
						<Label for="private-cache">Enable Private Cache</Label>
						<p class="text-sm text-muted-foreground">
							Cache per-user (cookie-based) responses. Requires more memory.
						</p>
					</div>
					<Switch id="private-cache" bind:checked={privateEnabled} />
				</div>
			</Card.Content>
			<Card.Footer>
				<Button onclick={handleSaveGlobal} disabled={savingGlobal}>
					{#if savingGlobal}
						<Loader2 class="mr-2 h-4 w-4 animate-spin" />
					{/if}
					Save Global Settings
				</Button>
			</Card.Footer>
		</Card.Root>

		<!-- Per-Account Usage -->
		<Card.Root>
			<Card.Header>
				<Card.Title>Cache Usage by Account</Card.Title>
				<Card.Description>Per-account and per-domain cache disk usage breakdown.</Card.Description>
			</Card.Header>
			<Card.Content>
				{#if usage.length === 0}
					<div class="py-8 text-center">
						<Zap class="mx-auto h-12 w-12 text-muted-foreground" />
						<p class="mt-2 text-muted-foreground">No accounts with domains found.</p>
					</div>
				{:else}
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head class="w-8"></Table.Head>
								<Table.Head>Account</Table.Head>
								<Table.Head>Domains</Table.Head>
								<Table.Head>Cache Size</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each usage as account (account.account_id)}
								<Table.Row
									class="cursor-pointer"
									onclick={() => toggleAccount(account.account_id)}
								>
									<Table.Cell>
										{#if expandedAccounts.has(account.account_id)}
											<ChevronUp class="h-4 w-4" />
											<span class="sr-only">Collapse</span>
										{:else}
											<ChevronDown class="h-4 w-4" />
											<span class="sr-only">Expand</span>
										{/if}
									</Table.Cell>
									<Table.Cell class="font-medium">{account.username}</Table.Cell>
									<Table.Cell>{account.domains.length}</Table.Cell>
									<Table.Cell>{formatBytes(account.total_size_bytes)}</Table.Cell>
								</Table.Row>

								{#if expandedAccounts.has(account.account_id)}
									{#each account.domains as domain (domain.domain_id)}
										<Table.Row class="bg-muted/50">
											<Table.Cell></Table.Cell>
											<Table.Cell
												class="pl-8 text-sm text-muted-foreground"
												colspan={2}
											>
												{domain.domain}
											</Table.Cell>
											<Table.Cell class="text-sm">
												{formatBytes(domain.size_bytes)}
											</Table.Cell>
										</Table.Row>
									{/each}
								{/if}
							{/each}
						</Table.Body>
					</Table.Root>
				{/if}
			</Card.Content>
		</Card.Root>
	{/if}
</div>

<ConfirmDialog
	bind:open={purgeAllOpen}
	title="Purge All Cache"
	description="This will delete all cached data server-wide. Active sites may experience a temporary performance dip while the cache rebuilds. This action cannot be undone."
	confirmLabel="Purge All"
	onConfirm={handlePurgeAll}
/>
