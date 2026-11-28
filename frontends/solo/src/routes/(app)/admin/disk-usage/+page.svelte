<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Progress } from '$lib/components/ui/progress';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Table from '$lib/components/ui/table';
	import * as Card from '$lib/components/ui/card';
	import * as AlertDialog from '$lib/components/ui/alert-dialog';
	import { diskUsageAdminApi } from '$lib/api/disk-usage';
	import type { DiskOverview, DiskCategory, DirectoryEntry } from '$lib/types';
	import {
		HardDrive,
		FolderOpen,
		Trash2,
		ChevronRight,
		ArrowLeft,
		RefreshCw,
		Loader2
	} from '@lucide/svelte';

	let overview: DiskOverview | null = $state(null);
	let loading = $state(true);
	let refreshing = $state(false);

	// Directory browser state
	let browseEntries: DirectoryEntry[] = $state([]);
	let browsePath = $state('');
	let browseLoading = $state(false);
	let browseHistory: string[] = $state([]);

	// Cleanup state
	let cleanupConfirmOpen = $state(false);
	let cleanupCategory = $state('');
	let cleanupCategoryName = $state('');
	let cleaningUp = $state(false);

	onMount(() => {
		loadOverview();
	});

	async function loadOverview() {
		loading = true;
		try {
			overview = await diskUsageAdminApi.overview();
		} catch (err) {
			toast.error('Failed to load disk usage', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	async function refreshOverview() {
		refreshing = true;
		try {
			overview = await diskUsageAdminApi.overview();
			toast.success('Disk usage refreshed');
		} catch (err) {
			toast.error('Failed to refresh disk usage', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			refreshing = false;
		}
	}

	async function browseDir(path: string, pushHistory = true) {
		browseLoading = true;
		try {
			browseEntries = await diskUsageAdminApi.browse(path);
			if (pushHistory && browsePath && browsePath !== path) {
				browseHistory = [...browseHistory, browsePath];
			}
			browsePath = path;
		} catch (err) {
			toast.error('Failed to browse directory', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			browseLoading = false;
		}
	}

	async function goBack() {
		if (browseHistory.length > 0) {
			const prev = browseHistory[browseHistory.length - 1];
			browseHistory = browseHistory.slice(0, -1);
			await browseDir(prev, false);
		} else {
			closeBrowser();
		}
	}

	function closeBrowser() {
		browsePath = '';
		browseEntries = [];
		browseHistory = [];
	}

	function openCleanupDialog(category: string, name: string) {
		cleanupCategory = category;
		cleanupCategoryName = name;
		cleanupConfirmOpen = true;
	}

	async function handleCleanup() {
		cleaningUp = true;
		try {
			const result = await diskUsageAdminApi.cleanup(cleanupCategory);
			toast.success(`Cleaned up ${cleanupCategoryName}`, {
				description: `Freed ${formatBytes(result.freed_bytes)}`
			});
			cleanupConfirmOpen = false;
			// Refresh overview to show updated sizes
			await refreshOverview();
		} catch (err) {
			toast.error('Cleanup failed', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			cleaningUp = false;
		}
	}

	function getCategorySlug(name: string): string {
		const map: Record<string, string> = {
			'System Logs': 'logs',
			'Temp Files': 'tmp',
			'Nginx Cache': 'nginx-cache',
			'Backups': 'backups'
		};
		return map[name] || '';
	}

	function formatBytes(bytes: number): string {
		if (bytes === 0) return '0 B';
		const units = ['B', 'KB', 'MB', 'GB', 'TB'];
		const i = Math.floor(Math.log(bytes) / Math.log(1024));
		const val = bytes / Math.pow(1024, i);
		return `${val.toFixed(val < 10 ? 2 : 1)} ${units[i]}`;
	}

	function getUsageColor(pct: number): string {
		if (pct >= 90) return 'bg-red-500';
		if (pct >= 75) return 'bg-orange-500';
		if (pct >= 50) return 'bg-yellow-500';
		return 'bg-primary';
	}

	let breadcrumbs = $derived.by(() => {
		const parts = browsePath.split('/').filter(Boolean);
		const crumbs: { name: string; path: string }[] = [];
		let current = '';
		for (const part of parts) {
			current += '/' + part;
			crumbs.push({ name: part, path: current });
		}
		return crumbs;
	});

	let totalParentSize = $derived(
		browseEntries.reduce((sum, e) => sum + e.size_bytes, 0)
	);
</script>

<svelte:head>
	<title>Disk Usage - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader title="Disk Usage" description="Analyze server storage and clean up disk space">
		{#snippet actions()}
			<Button variant="outline" onclick={refreshOverview} disabled={refreshing}>
				<RefreshCw class="mr-2 h-4 w-4 {refreshing ? 'animate-spin' : ''}" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	{#if loading}
		<Card.Root>
			<Card.Content>
				<div class="space-y-4">
					<Skeleton class="h-6 w-64" />
					<Skeleton class="h-4 w-full" />
					<div class="space-y-3 pt-4">
						{#each Array(6) as _}
							<div class="flex items-center gap-4">
								<Skeleton class="h-5 w-40" />
								<Skeleton class="h-5 flex-1" />
								<Skeleton class="h-5 w-20" />
							</div>
						{/each}
					</div>
				</div>
			</Card.Content>
		</Card.Root>
	{:else if overview}
		<!-- Overview Card -->
		<Card.Root>
			<Card.Header>
				<div class="flex items-center gap-2">
					<HardDrive class="h-5 w-5 text-muted-foreground" />
					<Card.Title>Server Disk Usage</Card.Title>
				</div>
			</Card.Header>
			<Card.Content>
				<div class="space-y-3">
					<div class="flex items-baseline justify-between">
						<span class="text-2xl font-bold">
							{formatBytes(overview.used_bytes)} / {formatBytes(overview.total_bytes)}
						</span>
						<span class="text-sm text-muted-foreground">
							{overview.usage_pct.toFixed(1)}% used
						</span>
					</div>
					<div class="relative h-4 w-full overflow-hidden rounded-full bg-primary/20">
						<div
							class="h-full rounded-full transition-all {getUsageColor(overview.usage_pct)}"
							style="width: {Math.min(overview.usage_pct, 100)}%"
						></div>
					</div>
					<p class="text-sm text-muted-foreground">
						{formatBytes(overview.available_bytes)} available
					</p>
				</div>
			</Card.Content>
		</Card.Root>

		<!-- Category Breakdown -->
		<Card.Root>
			<Card.Header>
				<Card.Title>Storage Breakdown</Card.Title>
				<Card.Description>Disk usage by category, sorted by size</Card.Description>
			</Card.Header>
			<Card.Content>
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Category</Table.Head>
								<Table.Head>Path</Table.Head>
								<Table.Head class="text-right">Size</Table.Head>
								<Table.Head class="w-48">% of Used</Table.Head>
								<Table.Head class="text-right">Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each [...overview.categories].sort((a, b) => b.size_bytes - a.size_bytes) as cat (cat.name)}
								{@const pct = overview.used_bytes > 0 ? (cat.size_bytes / overview.used_bytes) * 100 : 0}
								<Table.Row>
									<Table.Cell class="font-medium">{cat.name}</Table.Cell>
									<Table.Cell>
										{#if cat.path}
											<code class="text-xs text-muted-foreground">{cat.path}</code>
										{:else}
											<span class="text-xs text-muted-foreground">Everything not listed above: the system, swap and other folders</span>
										{/if}
									</Table.Cell>
									<Table.Cell class="text-right font-mono text-sm">
										{formatBytes(cat.size_bytes)}
									</Table.Cell>
									<Table.Cell>
										<div class="flex items-center gap-2">
											<div class="relative h-2 flex-1 overflow-hidden rounded-full bg-primary/20">
												<div
													class="h-full rounded-full bg-primary transition-all"
													style="width: {Math.min(pct, 100)}%"
												></div>
											</div>
											<span class="text-xs text-muted-foreground w-10 text-right">
												{pct.toFixed(1)}%
											</span>
										</div>
									</Table.Cell>
									<Table.Cell class="text-right">
										<div class="flex items-center justify-end gap-1">
											{#if cat.cleanable}
												<Button
													variant="ghost"
													size="sm"
													onclick={() => openCleanupDialog(getCategorySlug(cat.name), cat.name)}
												>
													<Trash2 class="mr-1 h-3 w-3" />
													Clean
												</Button>
											{/if}
											{#if cat.browsable !== false}
												<Button
													variant="ghost"
													size="sm"
													onclick={() => browseDir(cat.path)}
												>
													<FolderOpen class="mr-1 h-3 w-3" />
													Browse
												</Button>
											{/if}
										</div>
									</Table.Cell>
								</Table.Row>
							{/each}
						</Table.Body>
					</Table.Root>
				</div>
			</Card.Content>
		</Card.Root>

		<!-- Directory Browser -->
		{#if browsePath}
			<Card.Root>
				<Card.Header>
					<div class="flex items-center justify-between">
						<div class="space-y-1">
							<Card.Title>Directory Browser</Card.Title>
							<div class="flex items-center gap-1 text-sm text-muted-foreground">
								<button
									class="hover:text-foreground hover:underline"
									onclick={closeBrowser}
								>
									Overview
								</button>
								{#each breadcrumbs as crumb, i}
									<ChevronRight class="h-3 w-3" />
									{#if i === breadcrumbs.length - 1}
										<span class="text-foreground font-medium">{crumb.name}</span>
									{:else}
										<button
											class="hover:text-foreground hover:underline"
											onclick={() => browseDir(crumb.path)}
										>
											{crumb.name}
										</button>
									{/if}
								{/each}
							</div>
						</div>
						<div class="flex items-center gap-2">
							<Button variant="outline" size="sm" onclick={goBack}>
								<ArrowLeft class="mr-1 h-3 w-3" />
								Back
							</Button>
							<Button variant="ghost" size="sm" onclick={closeBrowser}>
								Close
							</Button>
						</div>
					</div>
				</Card.Header>
				<Card.Content>
					{#if browseLoading}
						<div class="space-y-3">
							{#each Array(5) as _}
								<div class="flex items-center gap-4">
									<Skeleton class="h-5 w-5" />
									<Skeleton class="h-5 w-48" />
									<Skeleton class="h-5 flex-1" />
									<Skeleton class="h-5 w-20" />
								</div>
							{/each}
						</div>
					{:else if browseEntries.length === 0}
						<p class="text-center text-muted-foreground py-8">Directory is empty</p>
					{:else}
						<div class="rounded-md border overflow-x-auto">
							<Table.Root>
								<Table.Header>
									<Table.Row>
										<Table.Head>Name</Table.Head>
										<Table.Head class="text-right">Size</Table.Head>
										<Table.Head class="w-48">% of Parent</Table.Head>
									</Table.Row>
								</Table.Header>
								<Table.Body>
									{#each browseEntries as entry (entry.path)}
										{@const pct = totalParentSize > 0 ? (entry.size_bytes / totalParentSize) * 100 : 0}
										<Table.Row
											class={entry.is_dir ? 'cursor-pointer hover:bg-muted/50' : ''}
											onclick={() => entry.is_dir && browseDir(entry.path)}
										>
											<Table.Cell>
												<div class="flex items-center gap-2">
													{#if entry.is_dir}
														<FolderOpen class="h-4 w-4 text-blue-500" />
													{:else}
														<div class="h-4 w-4"></div>
													{/if}
													<span class="font-medium">{entry.name}</span>
													{#if entry.is_dir}
														<ChevronRight class="h-3 w-3 text-muted-foreground" />
													{/if}
												</div>
											</Table.Cell>
											<Table.Cell class="text-right font-mono text-sm">
												{formatBytes(entry.size_bytes)}
											</Table.Cell>
											<Table.Cell>
												<div class="flex items-center gap-2">
													<div class="relative h-2 flex-1 overflow-hidden rounded-full bg-primary/20">
														<div
															class="h-full rounded-full bg-primary transition-all"
															style="width: {Math.min(pct, 100)}%"
														></div>
													</div>
													<span class="text-xs text-muted-foreground w-10 text-right">
														{pct.toFixed(1)}%
													</span>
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
		{/if}
	{/if}
</div>

<!-- Cleanup Confirmation Dialog -->
<AlertDialog.Root bind:open={cleanupConfirmOpen}>
	<AlertDialog.Content>
		<AlertDialog.Header>
			<AlertDialog.Title>Clean Up {cleanupCategoryName}?</AlertDialog.Title>
			<AlertDialog.Description>
				{#if cleanupCategory === 'logs'}
					This will delete rotated log files (*.gz, *.old, numbered logs) from /var/log.
				{:else if cleanupCategory === 'tmp'}
					This will delete temporary files older than 7 days from /tmp.
				{:else if cleanupCategory === 'nginx-cache'}
					This will purge the entire Nginx cache.
				{:else if cleanupCategory === 'backups'}
					This will delete backup files older than 30 days.
				{/if}
				This action cannot be undone.
			</AlertDialog.Description>
		</AlertDialog.Header>
		<AlertDialog.Footer>
			<AlertDialog.Cancel disabled={cleaningUp}>Cancel</AlertDialog.Cancel>
			<AlertDialog.Action onclick={handleCleanup} disabled={cleaningUp}>
				{#if cleaningUp}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
					Cleaning...
				{:else}
					Clean Up
				{/if}
			</AlertDialog.Action>
		</AlertDialog.Footer>
	</AlertDialog.Content>
</AlertDialog.Root>
