<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		KeyRound,
		Plus,
		Trash2,
		Loader2,
		Fingerprint
	} from '@lucide/svelte';
	import { sshKeysApi } from '$lib/api/ssh-keys';
	import type { SshKey, CreateSshKeyRequest } from '$lib/types';
	import { relativeTime } from '$lib/utils/format';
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
	import * as Dialog from '$lib/components/ui/dialog';

	// ── State ──────────────────────────────────────────────────────────
	let keys: SshKey[] = $state([]);
	let loading = $state(true);

	// Add dialog
	let addDialogOpen = $state(false);
	let addLoading = $state(false);
	let newKeyName = $state('');
	let newPublicKey = $state('');

	// Delete dialog
	let deleteDialogOpen = $state(false);
	let keyToDelete: SshKey | null = $state(null);

	// ── Derived stats ──────────────────────────────────────────────────
	let totalKeys = $derived(keys.length);
	let uniqueKeyTypes = $derived(new Set(keys.map((k) => k.key_type)).size);

	// ── Validation ─────────────────────────────────────────────────────
	let keyNameValid = $derived(newKeyName.trim().length >= 1 && newKeyName.trim().length <= 128);
	let publicKeyValid = $derived(
		newPublicKey.trim().length > 0 &&
			(newPublicKey.trim().startsWith('ssh-rsa ') ||
				newPublicKey.trim().startsWith('ssh-ed25519 ') ||
				newPublicKey.trim().startsWith('ssh-dss ') ||
				newPublicKey.trim().startsWith('ecdsa-sha2-'))
	);
	let addFormValid = $derived(keyNameValid && publicKeyValid);

	// ── Data loading ───────────────────────────────────────────────────
	async function loadKeys() {
		loading = true;
		try {
			keys = await sshKeysApi.list();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load SSH keys');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadKeys();
	});

	// ── Add key ────────────────────────────────────────────────────────
	function resetAddForm() {
		newKeyName = '';
		newPublicKey = '';
	}

	function openAddDialog() {
		resetAddForm();
		addDialogOpen = true;
	}

	async function handleAdd() {
		if (!addFormValid) return;

		addLoading = true;
		try {
			const request: CreateSshKeyRequest = {
				name: newKeyName.trim(),
				public_key: newPublicKey.trim()
			};
			await sshKeysApi.add(request);
			toast.success(`SSH key "${newKeyName.trim()}" added successfully`);
			addDialogOpen = false;
			await loadKeys();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to add SSH key');
		} finally {
			addLoading = false;
		}
	}

	// ── Delete key ─────────────────────────────────────────────────────
	function openDeleteDialog(key: SshKey) {
		keyToDelete = key;
		deleteDialogOpen = true;
	}

	async function handleDelete() {
		if (!keyToDelete) return;

		try {
			await sshKeysApi.delete(keyToDelete.id);
			toast.success(`SSH key "${keyToDelete.name}" deleted successfully`);
			keyToDelete = null;
			await loadKeys();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete SSH key');
			throw err;
		}
	}
</script>

<svelte:head>
	<title>SSH Keys - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<!-- Header -->
	<PageHeader title="SSH Keys" description="Manage SSH public keys for secure access.">
		{#snippet actions()}
			<Button onclick={openAddDialog}>
				<Plus class="mr-2 h-4 w-4" />
				Add SSH Key
			</Button>
		{/snippet}
	</PageHeader>

	{#if loading}
		<!-- Loading skeletons -->
		<div class="grid gap-4 sm:grid-cols-2">
			{#each Array(2) as _, i (i)}
				<Skeleton class="h-24 w-full" />
			{/each}
		</div>
		<Skeleton class="h-64 w-full" />
	{:else}
		<!-- Summary stats -->
		<div class="grid gap-4 sm:grid-cols-2">
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-primary/10 p-2">
						<KeyRound class="h-5 w-5 text-primary" />
					</div>
					<div>
						<p class="text-2xl font-bold">{totalKeys}</p>
						<p class="text-sm text-muted-foreground">Total Keys</p>
					</div>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-blue-500/10 p-2">
						<Fingerprint class="h-5 w-5 text-blue-500" />
					</div>
					<div>
						<p class="text-2xl font-bold">{uniqueKeyTypes}</p>
						<p class="text-sm text-muted-foreground">Key Types</p>
					</div>
				</Card.Content>
			</Card.Root>
		</div>

		<!-- Key list or empty state -->
		{#if keys.length === 0}
			<EmptyState
				icon={KeyRound}
				title="No SSH keys"
				description="Add your first SSH public key to enable secure access."
			>
				{#snippet actions()}
					<Button onclick={openAddDialog}>
						<Plus class="mr-2 h-4 w-4" />
						Add SSH Key
					</Button>
				{/snippet}
			</EmptyState>
		{:else}
			<Card.Root>
				<Card.Header>
					<Card.Title>All SSH Keys</Card.Title>
					<Card.Description>
						Your authorized SSH public keys.
					</Card.Description>
				</Card.Header>
				<Card.Content>
					<div class="rounded-md border overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Name</Table.Head>
									<Table.Head>Type</Table.Head>
									<Table.Head>Fingerprint</Table.Head>
									<Table.Head>Added</Table.Head>
									<Table.Head class="w-[80px]">Actions</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each keys as key (key.id)}
									<Table.Row>
										<Table.Cell class="font-medium">{key.name}</Table.Cell>
										<Table.Cell>
											<Badge variant="outline" class="uppercase">{key.key_type}</Badge>
										</Table.Cell>
										<Table.Cell class="max-w-[280px] truncate font-mono text-sm text-muted-foreground" title={key.fingerprint}>
											{key.fingerprint}
										</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground">
											{key.created_at ? relativeTime(key.created_at) : '---'}
										</Table.Cell>
										<Table.Cell>
											<div class="flex items-center gap-1">
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8 text-destructive hover:text-destructive"
													title="Delete"
													onclick={() => openDeleteDialog(key)}
												>
													<Trash2 class="h-3.5 w-3.5" />
													<span class="sr-only">Delete {key.name}</span>
												</Button>
											</div>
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

<!-- Add SSH Key Dialog -->
<Dialog.Root bind:open={addDialogOpen}>
	<Dialog.Content class="sm:max-w-[525px]">
		<Dialog.Header>
			<Dialog.Title>Add SSH Key</Dialog.Title>
			<Dialog.Description>
				Add a public SSH key to authorize secure shell access.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="key-name">Key Name</Label>
				<Input
					id="key-name"
					placeholder="My Laptop"
					bind:value={newKeyName}
					disabled={addLoading}
				/>
				{#if newKeyName.length > 0 && !keyNameValid}
					<p class="text-xs text-destructive">
						Key name must be between 1 and 128 characters.
					</p>
				{/if}
			</div>
			<div class="grid gap-2">
				<Label for="public-key">Public Key</Label>
				<Textarea
					id="public-key"
					class="min-h-[120px] font-mono text-sm"
					placeholder="ssh-rsa AAAA... or ssh-ed25519 AAAA..."
					bind:value={newPublicKey}
					disabled={addLoading}
				/>
				{#if newPublicKey.length > 0 && !publicKeyValid}
					<p class="text-xs text-destructive">
						Must be a valid SSH public key (ssh-rsa, ssh-ed25519, ssh-dss, or ecdsa-sha2-*).
					</p>
				{/if}
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (addDialogOpen = false)} disabled={addLoading}>
				Cancel
			</Button>
			<Button onclick={handleAdd} disabled={addLoading || !addFormValid}>
				{#if addLoading}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
					Adding...
				{:else}
					Add Key
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Delete Confirmation Dialog -->
<ConfirmDialog
	bind:open={deleteDialogOpen}
	title="Delete SSH Key"
	description="Are you sure you want to delete the SSH key &quot;{keyToDelete?.name ?? ''}&quot;? This will revoke access for any device using this key. This action cannot be undone."
	confirmLabel="Delete"
	onConfirm={handleDelete}
/>
