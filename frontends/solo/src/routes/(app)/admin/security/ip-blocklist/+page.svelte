<script lang="ts">
	import IpAddress from '$lib/components/security/ip-address.svelte';
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { securityApi } from '$lib/api/security';
	import type { IpBlocklist, IpBlocklistEntry, IpCheckResult } from '$lib/types';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import MiraserveRulesNote from '$lib/components/security/miraserve-rules-note.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Switch } from '$lib/components/ui/switch';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import {
		Ban,
		Plus,
		Trash2,
		RefreshCw,
		Search,
		CheckCircle,
		XCircle,
		Eye,
		Pencil
	} from '@lucide/svelte';

	let loading = $state(true);
	let blocklists = $state<IpBlocklist[]>([]);

	// CRUD Dialog
	let dialogOpen = $state(false);
	let editing = $state<IpBlocklist | null>(null);
	let form = $state({ name: '', source_url: '', update_frequency_hours: 24 });
	let saving = $state(false);

	// Delete
	let deleteOpen = $state(false);
	let deletingId = $state<number | null>(null);

	// Refresh
	let refreshingId = $state<number | null>(null);

	// On/off
	let togglingId = $state<number | null>(null);

	// IP Check
	let checkIp = $state('');
	let checking = $state(false);
	let checkResult = $state<IpCheckResult | null>(null);

	// Entries viewer
	let viewingId = $state<number | null>(null);
	let entries = $state<IpBlocklistEntry[]>([]);
	let entriesTotal = $state(0);
	let entriesPage = $state(1);
	let entriesLoading = $state(false);
	let entriesDialogOpen = $state(false);

	async function loadBlocklists() {
		loading = true;
		try {
			blocklists = await securityApi.listBlocklists();
		} catch (err) {
			toast.error('Failed to load blocklists', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadBlocklists();
	});

	function openAdd() {
		editing = null;
		form = { name: '', source_url: '', update_frequency_hours: 24 };
		dialogOpen = true;
	}

	function openEdit(bl: IpBlocklist) {
		editing = bl;
		form = { name: bl.name, source_url: bl.source_url, update_frequency_hours: bl.update_frequency_hours };
		dialogOpen = true;
	}

	async function handleSave() {
		if (!form.name.trim() || !form.source_url.trim()) {
			toast.error('Name and source URL are required');
			return;
		}
		saving = true;
		try {
			if (editing) {
				await securityApi.updateBlocklist(editing.id, form);
				toast.success('Blocklist updated');
			} else {
				await securityApi.createBlocklist(form);
				toast.success('Blocklist created');
			}
			dialogOpen = false;
			await loadBlocklists();
		} catch (err) {
			toast.error('Failed to save blocklist', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			saving = false;
		}
	}

	function openDelete(id: number) {
		deletingId = id;
		deleteOpen = true;
	}

	async function handleDelete() {
		if (deletingId === null) return;
		try {
			const res = await securityApi.deleteBlocklist(deletingId);
			if (res?.warning) toast.warning('Blocklist deleted — not applied yet', { description: res.warning });
			else toast.success('Blocklist deleted');
			deleteOpen = false;
			await loadBlocklists();
		} catch (err) {
			toast.error('Failed to delete blocklist', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	async function handleRefresh(id: number) {
		refreshingId = id;
		try {
			const result = await securityApi.refreshBlocklist(id);
			if (result.warning) {
				toast.warning(`Blocklist downloaded: ${result.entries_loaded.toLocaleString()} entries, not blocked yet`, {
					description: result.warning
				});
			} else {
				toast.success(`Blocklist refreshed: ${result.entries_loaded.toLocaleString()} entries blocked`, {
					description: result.skipped
						? `${result.skipped.toLocaleString()} lines skipped (not an address, or a private/reserved range).`
						: undefined
				});
			}
			await loadBlocklists();
		} catch (err) {
			toast.error('Failed to refresh blocklist', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			refreshingId = null;
		}
	}

	async function toggleBlocklist(bl: IpBlocklist, active: boolean) {
		togglingId = bl.id;
		try {
			const res = await securityApi.toggleBlocklist(bl.id, active);
			bl.is_active = active;
			if (res?.warning) toast.warning(`"${bl.name}" is off — not applied yet`, { description: res.warning });
			else toast.success(active ? `"${bl.name}" is blocking` : `"${bl.name}" is off — its addresses are unblocked`);
		} catch (err) {
			toast.error('Failed to change the blocklist', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
			await loadBlocklists();
		} finally {
			togglingId = null;
		}
	}

	async function handleCheckIp() {
		if (!checkIp.trim()) {
			toast.error('IP address is required');
			return;
		}
		checking = true;
		checkResult = null;
		try {
			checkResult = await securityApi.checkIp(checkIp.trim());
		} catch (err) {
			toast.error('Failed to check IP', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			checking = false;
		}
	}

	async function viewEntries(id: number) {
		viewingId = id;
		entriesPage = 1;
		entriesDialogOpen = true;
		await loadEntries();
	}

	async function loadEntries() {
		if (viewingId === null) return;
		entriesLoading = true;
		try {
			const res = await securityApi.blocklistEntries(viewingId, entriesPage, 50);
			entries = res.entries;
			entriesTotal = res.total;
		} catch (err) {
			toast.error('Failed to load entries', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			entriesLoading = false;
		}
	}

	function formatDate(d: string | null): string {
		if (!d) return 'Never';
		return new Date(d).toLocaleString();
	}

	let entriesTotalPages = $derived(Math.ceil(entriesTotal / 50));
</script>

<svelte:head>
	<title>IP Blocklist - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="IP Blocklist"
		description="Addresses on active lists get a 403 on every website (bot protection Allow rules win). Private ranges are never blocked."
	>
		{#snippet actions()}
			<Button variant="outline" onclick={loadBlocklists} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
			<Button onclick={openAdd}>
				<Plus class="mr-2 h-4 w-4" />
				Add Blocklist
			</Button>
		{/snippet}
	</PageHeader>

	<MiraserveRulesNote page="blocklists" />

	<!-- IP Check Tool -->
	<Card.Root>
		<Card.Header>
			<Card.Title>IP Reputation Check</Card.Title>
			<Card.Description>Check if an IP address is on any blocklist</Card.Description>
		</Card.Header>
		<Card.Content class="space-y-4">
			<div class="flex flex-col gap-3 sm:flex-row">
				<div class="flex-1">
					<Input placeholder="Enter IP address..." bind:value={checkIp} disabled={checking} />
				</div>
				<Button onclick={handleCheckIp} disabled={checking}>
					{#if checking}
						<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
						Checking...
					{:else}
						<Search class="mr-2 h-4 w-4" />
						Check IP
					{/if}
				</Button>
			</div>

			{#if checkResult}
				<div class="flex items-center gap-3 rounded-md border p-3">
					{#if checkResult.is_blocked}
						<XCircle class="h-5 w-5 text-red-500" />
						<div>
							<p class="text-sm font-medium text-red-600 dark:text-red-400">
								<IpAddress ip={checkResult.ip} showCountry /> is blocked
							</p>
							<p class="text-xs text-muted-foreground">
								Found on: {checkResult.matching_lists.join(', ')}
							</p>
						</div>
					{:else}
						<CheckCircle class="h-5 w-5 text-emerald-500" />
						<p class="text-sm font-medium text-emerald-600 dark:text-emerald-400">
							<IpAddress ip={checkResult.ip} showCountry /> is clean - not found on any blocklist
						</p>
					{/if}
				</div>
			{/if}
		</Card.Content>
	</Card.Root>

	<!-- Blocklist Sources -->
	<Card.Root>
		<Card.Header>
			<Card.Title>Blocklist Sources</Card.Title>
			<Card.Description>External IP blocklist feeds</Card.Description>
		</Card.Header>
		<Card.Content>
			{#if loading}
				<div class="space-y-2">
					{#each Array(3) as _, i (i)}
						<Skeleton class="h-12 w-full" />
					{/each}
				</div>
			{:else if blocklists.length === 0}
				<EmptyState
					icon={Ban}
					title="No blocklists configured"
					description="Add IP blocklist sources to protect against known threats."
				>
					{#snippet actions()}
						<Button onclick={openAdd}>
							<Plus class="mr-2 h-4 w-4" />
							Add Blocklist
						</Button>
					{/snippet}
				</EmptyState>
			{:else}
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Name</Table.Head>
								<Table.Head>Entries</Table.Head>
								<Table.Head>Last Updated</Table.Head>
								<Table.Head>Frequency</Table.Head>
								<Table.Head>Status</Table.Head>
								<Table.Head>Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each blocklists as bl (bl.id)}
								<Table.Row>
									<Table.Cell class="font-medium">{bl.name}</Table.Cell>
									<Table.Cell>{bl.entries_count.toLocaleString()}</Table.Cell>
									<Table.Cell class="text-sm whitespace-nowrap">
										{formatDate(bl.last_updated)}
									</Table.Cell>
									<Table.Cell class="text-sm">
										Every {bl.update_frequency_hours}h
									</Table.Cell>
									<Table.Cell>
										<Switch
											checked={bl.is_active}
											disabled={togglingId === bl.id}
											onCheckedChange={(checked) => toggleBlocklist(bl, checked === true)}
											aria-label={`Active: ${bl.name}`}
										/>
									</Table.Cell>
									<Table.Cell>
										<div class="flex gap-1">
											<Button
												variant="ghost"
												size="icon"
												class="h-8 w-8"
												onclick={() => viewEntries(bl.id)}
											>
												<Eye class="h-4 w-4" />
												<span class="sr-only">View entries</span>
											</Button>
											<Button
												variant="ghost"
												size="icon"
												class="h-8 w-8"
												disabled={refreshingId === bl.id}
												onclick={() => handleRefresh(bl.id)}
											>
												<RefreshCw class={`h-4 w-4 ${refreshingId === bl.id ? 'animate-spin' : ''}`} />
												<span class="sr-only">Refresh</span>
											</Button>
											<Button
												variant="ghost"
												size="icon"
												class="h-8 w-8"
												onclick={() => openEdit(bl)}
											>
												<Pencil class="h-4 w-4" />
												<span class="sr-only">Edit</span>
											</Button>
											<Button
												variant="ghost"
												size="icon"
												class="h-8 w-8 text-destructive hover:text-destructive"
												onclick={() => openDelete(bl.id)}
											>
												<Trash2 class="h-4 w-4" />
												<span class="sr-only">Delete</span>
											</Button>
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
</div>

<!-- Add/Edit Dialog -->
<Dialog.Root bind:open={dialogOpen}>
	<Dialog.Content class="sm:max-w-[500px]">
		<Dialog.Header>
			<Dialog.Title>{editing ? 'Edit Blocklist' : 'Add Blocklist'}</Dialog.Title>
			<Dialog.Description>Configure an IP blocklist source.</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="space-y-2">
				<Label for="bl-name">Name</Label>
				<Input id="bl-name" bind:value={form.name} disabled={saving} placeholder="e.g., Spamhaus DROP" />
			</div>
			<div class="space-y-2">
				<Label for="bl-url">Source URL</Label>
				<Input id="bl-url" bind:value={form.source_url} disabled={saving} placeholder="https://..." />
			</div>
			<div class="space-y-2">
				<Label for="bl-freq">Update Frequency (hours)</Label>
				<Input id="bl-freq" type="number" bind:value={form.update_frequency_hours} disabled={saving} min={1} />
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (dialogOpen = false)} disabled={saving}>Cancel</Button>
			<Button onclick={handleSave} disabled={saving}>
				{saving ? 'Saving...' : editing ? 'Update' : 'Create'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Entries Viewer Dialog -->
<Dialog.Root bind:open={entriesDialogOpen}>
	<Dialog.Content class="sm:max-w-[600px]">
		<Dialog.Header>
			<Dialog.Title>Blocklist Entries</Dialog.Title>
			<Dialog.Description>{entriesTotal.toLocaleString()} entries total</Dialog.Description>
		</Dialog.Header>
		<div class="max-h-96 overflow-auto">
			{#if entriesLoading}
				<div class="space-y-2 p-4">
					{#each Array(5) as _, i (i)}
						<Skeleton class="h-8 w-full" />
					{/each}
				</div>
			{:else}
				<div class="rounded-md border">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>IP / CIDR</Table.Head>
								<Table.Head>Category</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each entries as entry (entry.id)}
								<Table.Row>
									<Table.Cell class="text-sm"><IpAddress ip={entry.ip_cidr} /></Table.Cell>
									<Table.Cell class="text-sm">{entry.category ?? '--'}</Table.Cell>
								</Table.Row>
							{/each}
						</Table.Body>
					</Table.Root>
				</div>
			{/if}
		</div>
		{#if entriesTotalPages > 1}
			<div class="mt-4 flex items-center justify-center gap-2">
				<Button
					variant="outline"
					size="sm"
					disabled={entriesPage <= 1}
					onclick={() => { entriesPage--; loadEntries(); }}
				>
					Previous
				</Button>
				<span class="text-sm text-muted-foreground">
					Page {entriesPage} of {entriesTotalPages}
				</span>
				<Button
					variant="outline"
					size="sm"
					disabled={entriesPage >= entriesTotalPages}
					onclick={() => { entriesPage++; loadEntries(); }}
				>
					Next
				</Button>
			</div>
		{/if}
	</Dialog.Content>
</Dialog.Root>

<!-- Delete Confirmation -->
<ConfirmDialog
	bind:open={deleteOpen}
	title="Delete Blocklist"
	description="Are you sure you want to delete this blocklist source? All associated entries will be removed."
	confirmLabel="Delete"
	onConfirm={handleDelete}
/>
