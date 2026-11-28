<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { Shield, Trash2, Plus } from '@lucide/svelte';
	import { emailAdminApi, type DomainFilter } from '$lib/api/email-admin';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Textarea } from '$lib/components/ui/textarea';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Select from '$lib/components/ui/select';

	let loading = $state(true);
	let filters = $state<DomainFilter[]>([]);
	let activeTab = $state<'all' | 'block' | 'allow'>('all');

	// Add form state
	let newDomain = $state('');
	let newFilterType = $state('block');
	let newNotes = $state('');
	let adding = $state(false);
	let deleteOpen = $state(false);
	let deleteTarget = $state<DomainFilter | null>(null);

	let filteredEntries = $derived.by(() => {
		if (activeTab === 'all') return filters;
		return filters.filter((f) => f.filter_type === activeTab);
	});

	let blockedCount = $derived(filters.filter((f) => f.filter_type === 'block').length);
	let allowedCount = $derived(filters.filter((f) => f.filter_type === 'allow').length);

	onMount(async () => {
		await loadFilters();
	});

	async function loadFilters() {
		loading = true;
		try {
			filters = await emailAdminApi.listDomainFilters();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load domain filters');
		} finally {
			loading = false;
		}
	}

	async function addFilter() {
		if (!newDomain.trim()) {
			toast.error('Domain is required');
			return;
		}

		adding = true;
		try {
			const created = await emailAdminApi.createDomainFilter({
				domain: newDomain.trim(),
				filter_type: newFilterType,
				notes: newNotes.trim() || undefined
			});
			filters = [created, ...filters];
			newDomain = '';
			newNotes = '';
			newFilterType = 'block';
			toast.success(`Domain filter added for ${created.domain}`);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to add domain filter');
		} finally {
			adding = false;
		}
	}

	function confirmDelete(filter: DomainFilter) {
		deleteTarget = filter;
		deleteOpen = true;
	}

	async function handleDelete() {
		if (!deleteTarget) return;
		try {
			await emailAdminApi.deleteDomainFilter(deleteTarget.id);
			filters = filters.filter((f) => f.id !== deleteTarget!.id);
			toast.success(`Filter for ${deleteTarget.domain} deleted`);
			deleteTarget = null;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete filter');
		}
	}

	function formatDate(iso: string): string {
		try {
			return new Date(iso).toLocaleDateString('en-US', {
				year: 'numeric',
				month: 'short',
				day: 'numeric',
				hour: '2-digit',
				minute: '2-digit'
			});
		} catch {
			return iso;
		}
	}

	function getFilterTypeLabel(type: string): string {
		return type === 'block' ? 'Block' : type === 'allow' ? 'Allow' : type;
	}
</script>

<svelte:head>
	<title>Domain Filters - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Domain Filters"
		description="Block or allow email domains in Rspamd filtering."
	/>

	<!-- Add Filter Form -->
	<Card.Root>
		<Card.Header>
			<Card.Title>Add Domain Filter</Card.Title>
		</Card.Header>
		<Card.Content>
			<div class="flex flex-col gap-4">
				<div class="flex flex-wrap items-end gap-4">
					<div class="space-y-2 flex-1 min-w-[200px]">
						<Label for="domain">Domain</Label>
						<Input
							id="domain"
							placeholder="example.com"
							bind:value={newDomain}
							onkeydown={(e) => { if (e.key === 'Enter') addFilter(); }}
						/>
					</div>
					<div class="space-y-2 min-w-[140px]">
						<Label>Type</Label>
						<Select.Root
							type="single"
							value={newFilterType}
							onValueChange={(v) => (newFilterType = v)}
						>
							<Select.Trigger>
								{getFilterTypeLabel(newFilterType)}
							</Select.Trigger>
							<Select.Content>
								<Select.Item value="block" label="Block">Block</Select.Item>
								<Select.Item value="allow" label="Allow">Allow</Select.Item>
							</Select.Content>
						</Select.Root>
					</div>
					<Button onclick={addFilter} disabled={adding}>
						<Plus class="mr-1.5 h-4 w-4" />
						{adding ? 'Adding...' : 'Add'}
					</Button>
				</div>
				<div class="space-y-2">
					<Label for="notes">Notes (optional)</Label>
					<Textarea
						id="notes"
						placeholder="Reason for filtering this domain..."
						bind:value={newNotes}
						rows={2}
					/>
				</div>
			</div>
		</Card.Content>
	</Card.Root>

	{#if loading}
		<Skeleton class="h-64 w-full" />
	{:else}
		<!-- Tab Buttons -->
		<div class="flex items-center gap-2">
			<Button
				variant={activeTab === 'all' ? 'default' : 'outline'}
				size="sm"
				onclick={() => (activeTab = 'all')}
			>
				All ({filters.length})
			</Button>
			<Button
				variant={activeTab === 'block' ? 'default' : 'outline'}
				size="sm"
				onclick={() => (activeTab = 'block')}
			>
				Blocked ({blockedCount})
			</Button>
			<Button
				variant={activeTab === 'allow' ? 'default' : 'outline'}
				size="sm"
				onclick={() => (activeTab = 'allow')}
			>
				Allowed ({allowedCount})
			</Button>
		</div>

		{#if filteredEntries.length === 0}
			<EmptyState
				icon={Shield}
				title="No domain filters"
				description={activeTab === 'all'
					? 'No domain filters configured yet. Add one above.'
					: `No ${activeTab}ed domains found.`}
			/>
		{:else}
			<Card.Root>
				<Card.Header>
					<Card.Title>
						{filteredEntries.length} filter{filteredEntries.length !== 1 ? 's' : ''}
					</Card.Title>
				</Card.Header>
				<Card.Content>
					<div class="rounded-md border overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Domain</Table.Head>
									<Table.Head>Type</Table.Head>
									<Table.Head>Notes</Table.Head>
									<Table.Head>Created</Table.Head>
									<Table.Head class="w-[80px]">Actions</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each filteredEntries as filter (filter.id)}
									<Table.Row>
										<Table.Cell class="font-mono text-sm">
											{filter.domain}
										</Table.Cell>
										<Table.Cell>
											<Badge
												variant={filter.filter_type === 'block'
													? 'destructive'
													: 'default'}
											>
												{getFilterTypeLabel(filter.filter_type)}
											</Badge>
										</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground max-w-xs truncate">
											{filter.notes ?? '-'}
										</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground whitespace-nowrap">
											{formatDate(filter.created_at)}
										</Table.Cell>
										<Table.Cell>
											<Button
												variant="ghost"
												size="icon"
												class="text-destructive"
												onclick={() => confirmDelete(filter)}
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
	{/if}
</div>

<ConfirmDialog
	bind:open={deleteOpen}
	title="Delete Domain Filter"
	description="Are you sure you want to delete the {deleteTarget?.filter_type ?? ''} filter for &quot;{deleteTarget?.domain ?? ''}&quot;?"
	confirmLabel="Delete"
	onConfirm={handleDelete}
/>
