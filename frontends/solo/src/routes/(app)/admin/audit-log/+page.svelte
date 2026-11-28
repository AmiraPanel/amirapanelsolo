<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { securityApi } from '$lib/api/security';
	import type { AuditLogEntry } from '$lib/types';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Input } from '$lib/components/ui/input';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Table from '$lib/components/ui/table';
	import * as AlertDialog from '$lib/components/ui/alert-dialog';
	import {
		FileText,
		RefreshCw,
		ChevronLeft,
		ChevronRight,
		Search,
		X,
		Trash2
	} from '@lucide/svelte';

	// ── State ──────────────────────────────────────────────────────────
	let loading = $state(true);
	let entries = $state<AuditLogEntry[]>([]);
	let total = $state(0);
	let currentPage = $state(1);
	let perPage = $state(50);

	let actionFilter = $state('');
	let resourceTypeFilter = $state('');

	let purgeOpen = $state(false);
	let purging = $state(false);
	let purgeDays = $state(90);

	// ── Derived ────────────────────────────────────────────────────────
	let totalPages = $derived(Math.max(1, Math.ceil(total / perPage)));
	let hasEntries = $derived(!loading && entries.length > 0);
	let isEmpty = $derived(!loading && entries.length === 0);
	let hasFilters = $derived(actionFilter.trim() !== '' || resourceTypeFilter.trim() !== '');

	// ── Data loading ───────────────────────────────────────────────────
	async function loadAuditLog() {
		loading = true;
		try {
			const params: {
				page: number;
				per_page: number;
				action?: string;
				resource_type?: string;
			} = {
				page: currentPage,
				per_page: perPage
			};
			if (actionFilter.trim()) params.action = actionFilter.trim();
			if (resourceTypeFilter.trim()) params.resource_type = resourceTypeFilter.trim();

			const res = await securityApi.auditLog(params);
			entries = res.entries;
			total = res.total;
		} catch (err) {
			toast.error('Failed to load audit log', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAuditLog();
	});

	// ── Actions ────────────────────────────────────────────────────────
	function applyFilters() {
		currentPage = 1;
		loadAuditLog();
	}

	function clearFilters() {
		actionFilter = '';
		resourceTypeFilter = '';
		currentPage = 1;
		loadAuditLog();
	}

	function handleFilterKeydown(event: KeyboardEvent) {
		if (event.key === 'Enter') {
			applyFilters();
		}
	}

	function goToPreviousPage() {
		if (currentPage > 1) {
			currentPage--;
			loadAuditLog();
		}
	}

	function goToNextPage() {
		if (currentPage < totalPages) {
			currentPage++;
			loadAuditLog();
		}
	}

	async function handlePurge() {
		if (purgeDays < 0) {
			toast.error('Days must be 0 or greater');
			return;
		}
		purging = true;
		try {
			const olderThanDays = purgeDays >= 0 ? purgeDays : undefined;
			const res = await securityApi.purgeAuditLog(olderThanDays);
			toast.success('Audit log purged', {
				description: res.older_than_days === 0
					? `Deleted all ${res.deleted} entries`
					: `Deleted ${res.deleted} entries older than ${res.older_than_days} days`
			});
			purgeOpen = false;
			loadAuditLog();
		} catch (err) {
			toast.error('Failed to purge audit log', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			purging = false;
		}
	}

	// ── Helpers ────────────────────────────────────────────────────────
	function formatDateTime(dateStr: string | null): string {
		if (!dateStr) return '--';
		const date = new Date(dateStr);
		return date.toLocaleString(undefined, {
			year: 'numeric',
			month: 'short',
			day: 'numeric',
			hour: '2-digit',
			minute: '2-digit',
			second: '2-digit'
		});
	}

	function formatResource(type: string | null, id: string | null): string {
		if (!type && !id) return '--';
		const parts: string[] = [];
		if (type) parts.push(type);
		if (id) parts.push(id);
		return parts.join(' / ');
	}

	function truncateAccountId(id: string | null): string {
		if (!id) return '--';
		return id.length > 8 ? id.substring(0, 8) + '\u2026' : id;
	}

	function formatDetails(details: Record<string, unknown> | null): string {
		if (!details || Object.keys(details).length === 0) return '--';
		const json = JSON.stringify(details);
		return json.length > 60 ? json.substring(0, 60) + '...' : json;
	}

	function getActionVariant(
		action: string
	): 'default' | 'secondary' | 'destructive' | 'outline' {
		const lower = action.toLowerCase();
		if (lower.includes('delete') || lower.includes('remove') || lower.includes('suspend')) {
			return 'destructive';
		}
		if (lower.includes('create') || lower.includes('add') || lower.includes('enable')) {
			return 'default';
		}
		if (lower.includes('login') || lower.includes('auth')) {
			return 'secondary';
		}
		return 'outline';
	}
</script>

<svelte:head>
	<title>Audit Log - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<!-- Page Header -->
	<PageHeader
		title="Audit Log"
		description="Security event log for all panel activity"
	>
		{#snippet actions()}
			<Button variant="outline" onclick={() => (purgeOpen = true)}>
				<Trash2 class="mr-2 h-4 w-4" />
				Purge Logs
			</Button>
			<Button variant="outline" onclick={loadAuditLog} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4 {loading ? 'animate-spin' : ''}" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	<!-- Purge Confirmation Dialog -->
	<AlertDialog.Root bind:open={purgeOpen}>
		<AlertDialog.Content>
			<AlertDialog.Header>
				<AlertDialog.Title>Purge Audit Logs</AlertDialog.Title>
				<AlertDialog.Description>
					This will permanently delete audit log entries. This action cannot be undone.
				</AlertDialog.Description>
			</AlertDialog.Header>
			<div class="space-y-4 py-2">
				<div class="space-y-2">
					<label for="purge-days" class="text-sm font-medium">Delete entries older than (days)</label>
					<Input
						id="purge-days"
						type="number"
						min="0"
						bind:value={purgeDays}
						class="w-full"
					/>
				</div>
				<div class="flex flex-wrap gap-2">
					<Button variant="outline" size="sm" onclick={() => (purgeDays = 7)}>7 days</Button>
					<Button variant="outline" size="sm" onclick={() => (purgeDays = 30)}>30 days</Button>
					<Button variant="outline" size="sm" onclick={() => (purgeDays = 90)}>90 days</Button>
					<Button variant="outline" size="sm" onclick={() => (purgeDays = 0)}>All</Button>
				</div>
				{#if purgeDays === 0}
					<p class="text-sm text-destructive font-medium">Warning: This will delete ALL audit log entries.</p>
				{/if}
			</div>
			<AlertDialog.Footer>
				<AlertDialog.Cancel>Cancel</AlertDialog.Cancel>
				<Button variant="destructive" onclick={handlePurge} disabled={purging}>
					{purging ? 'Purging...' : 'Purge'}
				</Button>
			</AlertDialog.Footer>
		</AlertDialog.Content>
	</AlertDialog.Root>

	<!-- Filters Row -->
	<div class="flex flex-col gap-3 sm:flex-row sm:items-center">
		<Input
			placeholder="Filter by action..."
			aria-label="Filter by action"
			bind:value={actionFilter}
			onkeydown={handleFilterKeydown}
			class="w-full sm:max-w-[220px]"
		/>
		<Input
			placeholder="Filter by resource type..."
			aria-label="Filter by resource type"
			bind:value={resourceTypeFilter}
			onkeydown={handleFilterKeydown}
			class="w-full sm:max-w-[220px]"
		/>
		<div class="flex items-center gap-2">
			<Button variant="secondary" size="sm" onclick={applyFilters} disabled={loading}>
				<Search class="mr-2 h-4 w-4" />
				Search
			</Button>
			{#if hasFilters}
				<Button variant="ghost" size="sm" onclick={clearFilters} disabled={loading}>
					<X class="mr-2 h-4 w-4" />
					Clear
				</Button>
			{/if}
		</div>
	</div>

	<!-- Loading State -->
	{#if loading}
		<div class="rounded-md border overflow-x-auto">
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Time</Table.Head>
						<Table.Head>Action</Table.Head>
						<Table.Head>Resource</Table.Head>
						<Table.Head>Account ID</Table.Head>
						<Table.Head>IP Address</Table.Head>
						<Table.Head>Details</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each Array(8) as _, i (i)}
						<Table.Row>
							<Table.Cell><Skeleton class="h-4 w-36" /></Table.Cell>
							<Table.Cell><Skeleton class="h-5 w-24 rounded-full" /></Table.Cell>
							<Table.Cell><Skeleton class="h-4 w-28" /></Table.Cell>
							<Table.Cell><Skeleton class="h-4 w-16" /></Table.Cell>
							<Table.Cell><Skeleton class="h-4 w-24" /></Table.Cell>
							<Table.Cell><Skeleton class="h-4 w-40" /></Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		</div>

	<!-- Empty State -->
	{:else if isEmpty}
		<EmptyState
			icon={FileText}
			title="No audit log entries"
			description={hasFilters
				? 'No entries match your current filters. Try adjusting or clearing them.'
				: 'No security events have been recorded yet.'}
		>
			{#snippet actions()}
				{#if hasFilters}
					<Button variant="outline" onclick={clearFilters}>
						<X class="mr-2 h-4 w-4" />
						Clear Filters
					</Button>
				{/if}
			{/snippet}
		</EmptyState>

	<!-- Audit Log Table -->
	{:else if hasEntries}
		<div class="rounded-md border overflow-x-auto">
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Time</Table.Head>
						<Table.Head>Action</Table.Head>
						<Table.Head>Resource</Table.Head>
						<Table.Head>Account ID</Table.Head>
						<Table.Head>IP Address</Table.Head>
						<Table.Head>Details</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each entries as entry (entry.id)}
						<Table.Row>
							<!-- Time -->
							<Table.Cell class="whitespace-nowrap text-sm">
								{formatDateTime(entry.created_at)}
							</Table.Cell>

							<!-- Action -->
							<Table.Cell>
								<Badge variant={getActionVariant(entry.action)}>
									{entry.action}
								</Badge>
							</Table.Cell>

							<!-- Resource -->
							<Table.Cell class="text-sm">
								{#if entry.resource_type || entry.resource_id}
									<span class="font-medium">{entry.resource_type ?? ''}</span>
									{#if entry.resource_id}
										<span class="text-muted-foreground">
											/ {entry.resource_id}
										</span>
									{/if}
								{:else}
									<span class="text-muted-foreground">--</span>
								{/if}
							</Table.Cell>

							<!-- Account ID -->
							<Table.Cell class="font-mono text-sm">
								{#if entry.account_id}
									<span title={entry.account_id}>
										{truncateAccountId(entry.account_id)}
									</span>
								{:else}
									<span class="text-muted-foreground">--</span>
								{/if}
							</Table.Cell>

							<!-- IP Address -->
							<Table.Cell class="font-mono text-sm">
								{#if entry.ip_address}
									{entry.ip_address}
								{:else}
									<span class="text-muted-foreground">--</span>
								{/if}
							</Table.Cell>

							<!-- Details -->
							<Table.Cell class="max-w-[300px] truncate text-sm">
								{#if entry.details && Object.keys(entry.details).length > 0}
									<span
										class="cursor-help text-muted-foreground"
										title={JSON.stringify(entry.details, null, 2)}
									>
										{formatDetails(entry.details)}
									</span>
								{:else}
									<span class="text-muted-foreground">--</span>
								{/if}
							</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		</div>

		<!-- Pagination -->
		<div class="flex items-center justify-between">
			<p class="text-sm text-muted-foreground">
				Page {currentPage} of {totalPages}
				<span class="ml-1">({total} total {total === 1 ? 'entry' : 'entries'})</span>
			</p>
			<div class="flex items-center gap-2">
				<Button
					variant="outline"
					size="sm"
					onclick={goToPreviousPage}
					disabled={currentPage <= 1 || loading}
				>
					<ChevronLeft class="mr-1 h-4 w-4" />
					Previous
				</Button>
				<Button
					variant="outline"
					size="sm"
					onclick={goToNextPage}
					disabled={currentPage >= totalPages || loading}
				>
					Next
					<ChevronRight class="ml-1 h-4 w-4" />
				</Button>
			</div>
		</div>
	{/if}
</div>
