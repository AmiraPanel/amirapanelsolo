<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { apiKeysApi } from '$lib/api/api-keys';
	import type { ApiKey, ApiKeyCreated } from '$lib/types';
	import { relativeTime } from '$lib/utils/format';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Switch } from '$lib/components/ui/switch';
	import * as Select from '$lib/components/ui/select';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as DropdownMenu from '$lib/components/ui/dropdown-menu';
	import {
		Plus,
		Key,
		MoreHorizontal,
		Copy,
		Check,
		Pencil,
		ShieldOff,
		Trash2,
		Loader2,
		AlertTriangle
	} from '@lucide/svelte';

	// ── State ────────────────────────────────────────────────────────────
	let loading = $state(true);
	let keys = $state<ApiKey[]>([]);

	// Create dialog
	let createOpen = $state(false);
	let createLoading = $state(false);
	let createForm = $state({ name: '', fullAccess: true, scope: 'read', expires_at: '' });
	// Without Full Access a key gets one level (each includes the ones above it).
	const SCOPES: Record<string, string> = {
		read: 'Read only — view sites, files, logs',
		deploy: 'Deploy — read, plus deploy and run apps',
		manage: 'Manage — everything except admin and keys'
	};
	let createdKey = $state<ApiKeyCreated | null>(null);
	let copiedKey = $state(false);

	// Edit dialog
	let editOpen = $state(false);
	let editLoading = $state(false);
	let editTarget = $state<ApiKey | null>(null);
	let editForm = $state({ name: '', expires_at: '' });

	// Revoke confirmation
	let revokeOpen = $state(false);
	let revokeTarget = $state<ApiKey | null>(null);

	// Delete confirmation
	let deleteOpen = $state(false);
	let deleteTarget = $state<ApiKey | null>(null);

	// ── Derived ──────────────────────────────────────────────────────────
	let hasKeys = $derived(!loading && keys.length > 0);
	let isEmpty = $derived(!loading && keys.length === 0);

	// ── Helpers ──────────────────────────────────────────────────────────
	function getKeyStatus(key: ApiKey): 'active' | 'revoked' | 'expired' {
		if (key.is_revoked) return 'revoked';
		if (key.expires_at && new Date(key.expires_at) < new Date()) return 'expired';
		return 'active';
	}

	function getStatusVariant(status: 'active' | 'revoked' | 'expired'): 'default' | 'destructive' | 'secondary' {
		if (status === 'active') return 'default';
		if (status === 'revoked') return 'destructive';
		return 'secondary';
	}

	function getStatusLabel(status: 'active' | 'revoked' | 'expired'): string {
		if (status === 'active') return 'Active';
		if (status === 'revoked') return 'Revoked';
		return 'Expired';
	}

	function formatPermissions(perms: string[]): string {
		if (!perms || perms.length === 0) return 'None';
		if (perms.includes('*') || perms.includes('full_access')) return 'Full Access';
		return perms.join(', ');
	}

	// ── Load data ────────────────────────────────────────────────────────
	async function loadKeys() {
		loading = true;
		try {
			keys = await apiKeysApi.list();
		} catch (err) {
			toast.error('Failed to load API keys', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadKeys();
	});

	// ── Create ───────────────────────────────────────────────────────────
	function openCreateDialog() {
		createForm = { name: '', fullAccess: true, scope: 'read', expires_at: '' };
		createdKey = null;
		copiedKey = false;
		createOpen = true;
	}

	async function handleCreate() {
		if (!createForm.name.trim()) {
			toast.error('Please provide a name for the API key');
			return;
		}

		createLoading = true;
		try {
			const payload: { name: string; permissions?: string[]; expires_at?: string } = {
				name: createForm.name.trim()
			};
			// Always send the scopes: the server refuses a key without them.
			payload.permissions = createForm.fullAccess ? ['*'] : [createForm.scope];
			if (createForm.expires_at) {
				payload.expires_at = new Date(createForm.expires_at).toISOString();
			}

			createdKey = await apiKeysApi.create(payload);
			toast.success('API key created successfully');
			await loadKeys();
		} catch (err) {
			toast.error('Failed to create API key', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			createLoading = false;
		}
	}

	async function copyKey() {
		if (!createdKey) return;
		try {
			await navigator.clipboard.writeText(createdKey.raw_key);
			copiedKey = true;
			toast.success('API key copied to clipboard');
			setTimeout(() => {
				copiedKey = false;
			}, 2000);
		} catch {
			toast.error('Failed to copy to clipboard');
		}
	}

	// ── Edit ─────────────────────────────────────────────────────────────
	function openEditDialog(key: ApiKey) {
		editTarget = key;
		editForm = {
			name: key.name,
			expires_at: key.expires_at ? key.expires_at.split('T')[0] : ''
		};
		editOpen = true;
	}

	async function handleEdit() {
		if (!editTarget || !editForm.name.trim()) {
			toast.error('Please provide a name');
			return;
		}

		editLoading = true;
		try {
			const payload: { name?: string; expires_at?: string } = {};
			if (editForm.name.trim() !== editTarget.name) {
				payload.name = editForm.name.trim();
			}
			if (editForm.expires_at) {
				payload.expires_at = new Date(editForm.expires_at).toISOString();
			}

			await apiKeysApi.update(editTarget.id, payload);
			toast.success('API key updated');
			editOpen = false;
			editTarget = null;
			await loadKeys();
		} catch (err) {
			toast.error('Failed to update API key', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			editLoading = false;
		}
	}

	// ── Revoke ───────────────────────────────────────────────────────────
	function confirmRevoke(key: ApiKey) {
		revokeTarget = key;
		revokeOpen = true;
	}

	async function handleRevoke() {
		if (!revokeTarget) return;
		try {
			await apiKeysApi.revoke(revokeTarget.id);
			toast.success(`API key "${revokeTarget.name}" revoked`);
			revokeTarget = null;
			revokeOpen = false;
			await loadKeys();
		} catch (err) {
			toast.error('Failed to revoke API key', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	// ── Delete ───────────────────────────────────────────────────────────
	function confirmDelete(key: ApiKey) {
		deleteTarget = key;
		deleteOpen = true;
	}

	async function handleDelete() {
		if (!deleteTarget) return;
		try {
			await apiKeysApi.delete(deleteTarget.id);
			toast.success(`API key "${deleteTarget.name}" deleted`);
			deleteTarget = null;
			deleteOpen = false;
			await loadKeys();
		} catch (err) {
			toast.error('Failed to delete API key', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}
</script>

<svelte:head>
	<title>API Keys - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<!-- Page Header -->
	<PageHeader
		title="API Keys"
		description="Manage API keys for WHMCS, billing systems, and third-party integrations"
	>
		{#snippet actions()}
			<Button onclick={openCreateDialog}>
				<Plus class="mr-2 h-4 w-4" />
				Create API Key
			</Button>
		{/snippet}
	</PageHeader>

	<!-- Loading State -->
	{#if loading}
		<div class="rounded-md border overflow-x-auto">
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Name</Table.Head>
						<Table.Head>Key Prefix</Table.Head>
						<Table.Head>Permissions</Table.Head>
						<Table.Head>Last Used</Table.Head>
						<Table.Head>Status</Table.Head>
						<Table.Head>Created</Table.Head>
						<Table.Head class="w-[50px]"></Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each Array(3) as _, i (i)}
						<Table.Row>
							<Table.Cell><Skeleton class="h-4 w-32" /></Table.Cell>
							<Table.Cell><Skeleton class="h-4 w-24" /></Table.Cell>
							<Table.Cell><Skeleton class="h-5 w-20 rounded-full" /></Table.Cell>
							<Table.Cell><Skeleton class="h-4 w-20" /></Table.Cell>
							<Table.Cell><Skeleton class="h-5 w-16 rounded-full" /></Table.Cell>
							<Table.Cell><Skeleton class="h-4 w-14" /></Table.Cell>
							<Table.Cell><Skeleton class="h-8 w-8" /></Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		</div>

	<!-- Empty State -->
	{:else if isEmpty}
		<EmptyState
			icon={Key}
			title="No API keys"
			description="Create an API key to integrate with WHMCS or other billing systems."
		>
			{#snippet actions()}
				<Button onclick={openCreateDialog}>
					<Plus class="mr-2 h-4 w-4" />
					Create API Key
				</Button>
			{/snippet}
		</EmptyState>

	<!-- Keys Table -->
	{:else if hasKeys}
		<div class="rounded-md border overflow-x-auto">
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Name</Table.Head>
						<Table.Head>Key Prefix</Table.Head>
						<Table.Head>Permissions</Table.Head>
						<Table.Head>Last Used</Table.Head>
						<Table.Head>Status</Table.Head>
						<Table.Head>Created</Table.Head>
						<Table.Head class="w-[50px]"></Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each keys as key (key.id)}
						{@const status = getKeyStatus(key)}
						<Table.Row class={status !== 'active' ? 'opacity-60' : ''}>
							<!-- Name -->
							<Table.Cell>
								<div class={status === 'revoked' ? 'line-through' : ''}>
									<span class="font-medium">{key.name}</span>
								</div>
							</Table.Cell>

							<!-- Key Prefix -->
							<Table.Cell>
								<code class="rounded bg-muted px-1.5 py-0.5 text-xs font-mono">
									{key.key_prefix}...
								</code>
							</Table.Cell>

							<!-- Permissions -->
							<Table.Cell>
								<Badge variant="outline" class="text-xs">
									{formatPermissions(key.permissions)}
								</Badge>
							</Table.Cell>

							<!-- Last Used -->
							<Table.Cell>
								{#if key.last_used_at}
									<div>
										<div class="text-sm">{relativeTime(key.last_used_at)}</div>
										{#if key.last_used_ip}
											<div class="text-xs text-muted-foreground">{key.last_used_ip}</div>
										{/if}
									</div>
								{:else}
									<span class="text-muted-foreground">Never</span>
								{/if}
							</Table.Cell>

							<!-- Status -->
							<Table.Cell>
								<Badge variant={getStatusVariant(status)}>
									{getStatusLabel(status)}
								</Badge>
							</Table.Cell>

							<!-- Created -->
							<Table.Cell>
								{relativeTime(key.created_at)}
							</Table.Cell>

							<!-- Actions -->
							<Table.Cell>
								<DropdownMenu.Root>
									<DropdownMenu.Trigger>
										{#snippet child({ props })}
											<Button variant="ghost" size="icon" class="h-8 w-8" {...props}>
												<MoreHorizontal class="h-4 w-4" />
												<span class="sr-only">Open menu</span>
											</Button>
										{/snippet}
									</DropdownMenu.Trigger>
									<DropdownMenu.Content align="end">
										<DropdownMenu.Item
											onclick={() => openEditDialog(key)}
											disabled={status === 'revoked'}
										>
											<Pencil class="mr-2 h-4 w-4" />
											Edit
										</DropdownMenu.Item>
										{#if status === 'active'}
											<DropdownMenu.Item onclick={() => confirmRevoke(key)}>
												<ShieldOff class="mr-2 h-4 w-4" />
												Revoke
											</DropdownMenu.Item>
										{/if}
										<DropdownMenu.Separator />
										<DropdownMenu.Item
											variant="destructive"
											onclick={() => confirmDelete(key)}
										>
											<Trash2 class="mr-2 h-4 w-4" />
											Delete
										</DropdownMenu.Item>
									</DropdownMenu.Content>
								</DropdownMenu.Root>
							</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		</div>

		<p class="text-center text-sm text-muted-foreground">
			{keys.length} API key{keys.length === 1 ? '' : 's'}
		</p>
	{/if}
</div>

<!-- Create API Key Dialog -->
<Dialog.Root bind:open={createOpen}>
	<Dialog.Content class="sm:max-w-lg">
		<Dialog.Header>
			<Dialog.Title>
				{#if createdKey}
					API Key Created
				{:else}
					Create API Key
				{/if}
			</Dialog.Title>
			<Dialog.Description>
				{#if createdKey}
					Your new API key has been created. Copy it now -- it will not be shown again.
				{:else}
					Create a new API key for WHMCS or third-party integration.
				{/if}
			</Dialog.Description>
		</Dialog.Header>

		{#if createdKey}
			<!-- Show the raw key after creation -->
			<div class="space-y-4 py-4">
				<div class="rounded-lg border border-yellow-500/50 bg-yellow-500/10 p-4">
					<div class="flex items-start gap-3">
						<AlertTriangle class="mt-0.5 h-5 w-5 flex-shrink-0 text-yellow-500" />
						<div class="space-y-2 flex-1 min-w-0">
							<p class="text-sm font-medium text-yellow-600 dark:text-yellow-400">
								Save this key now. It will not be displayed again.
							</p>
							<div class="flex items-center gap-2">
								<code
									class="flex-1 min-w-0 break-all rounded bg-muted px-3 py-2 text-sm font-mono select-all"
								>
									{createdKey.raw_key}
								</code>
								<Button
									variant="outline"
									size="icon"
									class="flex-shrink-0"
									onclick={copyKey}
								>
									{#if copiedKey}
										<Check class="h-4 w-4 text-green-500" />
									{:else}
										<Copy class="h-4 w-4" />
									{/if}
									<span class="sr-only">Copy API key</span>
								</Button>
							</div>
						</div>
					</div>
				</div>

				<div class="grid gap-2 text-sm">
					<div class="flex justify-between">
						<span class="text-muted-foreground">Name</span>
						<span class="font-medium">{createdKey.name}</span>
					</div>
					<div class="flex justify-between">
						<span class="text-muted-foreground">Prefix</span>
						<code class="rounded bg-muted px-1.5 py-0.5 text-xs font-mono">{createdKey.key_prefix}...</code>
					</div>
					<div class="flex justify-between">
						<span class="text-muted-foreground">Permissions</span>
						<span>{formatPermissions(createdKey.permissions)}</span>
					</div>
					{#if createdKey.expires_at}
						<div class="flex justify-between">
							<span class="text-muted-foreground">Expires</span>
							<span>{new Date(createdKey.expires_at).toLocaleDateString()}</span>
						</div>
					{/if}
				</div>
			</div>

			<Dialog.Footer>
				<Button onclick={() => (createOpen = false)}>Done</Button>
			</Dialog.Footer>
		{:else}
			<!-- Create form -->
			<div class="grid gap-4 py-4">
				<div class="grid gap-2">
					<Label for="key-name">Key Name</Label>
					<Input
						id="key-name"
						placeholder="e.g., WHMCS Integration"
						bind:value={createForm.name}
						required
					/>
					<p class="text-xs text-muted-foreground">
						A descriptive name to identify this key's purpose.
					</p>
				</div>

				<div class="flex items-center justify-between rounded-lg border p-3">
					<div class="space-y-0.5">
						<Label for="full-access" class="text-sm font-medium">Full Access</Label>
						<p class="text-xs text-muted-foreground">
							Grant this key full access to all API endpoints.
						</p>
					</div>
					<Switch id="full-access" bind:checked={createForm.fullAccess} />
				</div>

				{#if !createForm.fullAccess}
					<div class="grid gap-2">
						<Label for="key-scope">Access level</Label>
						<Select.Root type="single" bind:value={createForm.scope}>
							<Select.Trigger id="key-scope" class="w-full">{SCOPES[createForm.scope]}</Select.Trigger>
							<Select.Content>
								{#each Object.entries(SCOPES) as [value, label] (value)}
									<Select.Item {value}>{label}</Select.Item>
								{/each}
							</Select.Content>
						</Select.Root>
					</div>
				{/if}

				<div class="grid gap-2">
					<Label for="key-expires">Expiry Date (optional)</Label>
					<Input
						id="key-expires"
						type="date"
						bind:value={createForm.expires_at}
					/>
					<p class="text-xs text-muted-foreground">
						Leave empty for a key that never expires.
					</p>
				</div>
			</div>

			<Dialog.Footer>
				<Button variant="outline" onclick={() => (createOpen = false)}>Cancel</Button>
				<Button onclick={handleCreate} disabled={createLoading}>
					{#if createLoading}
						<Loader2 class="mr-2 h-4 w-4 animate-spin" />
					{/if}
					Create Key
				</Button>
			</Dialog.Footer>
		{/if}
	</Dialog.Content>
</Dialog.Root>

<!-- Edit API Key Dialog -->
<Dialog.Root bind:open={editOpen}>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>Edit API Key</Dialog.Title>
			<Dialog.Description>
				Update the name or expiry date for this API key.
			</Dialog.Description>
		</Dialog.Header>

		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="edit-name">Key Name</Label>
				<Input
					id="edit-name"
					placeholder="e.g., WHMCS Integration"
					bind:value={editForm.name}
					required
				/>
			</div>

			<div class="grid gap-2">
				<Label for="edit-expires">Expiry Date (optional)</Label>
				<Input
					id="edit-expires"
					type="date"
					bind:value={editForm.expires_at}
				/>
				<p class="text-xs text-muted-foreground">
					Leave empty for a key that never expires.
				</p>
			</div>
		</div>

		<Dialog.Footer>
			<Button variant="outline" onclick={() => (editOpen = false)}>Cancel</Button>
			<Button onclick={handleEdit} disabled={editLoading}>
				{#if editLoading}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{/if}
				Save Changes
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Revoke Confirmation -->
<ConfirmDialog
	bind:open={revokeOpen}
	title="Revoke API Key"
	description="Are you sure you want to revoke the API key &quot;{revokeTarget?.name}&quot;? Any integrations using this key will immediately stop working. This cannot be undone."
	confirmLabel="Revoke Key"
	onConfirm={handleRevoke}
/>

<!-- Delete Confirmation -->
<ConfirmDialog
	bind:open={deleteOpen}
	title="Delete API Key"
	description="Are you sure you want to permanently delete the API key &quot;{deleteTarget?.name}&quot;? This action cannot be undone."
	confirmLabel="Delete Key"
	onConfirm={handleDelete}
/>
