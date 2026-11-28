<script lang="ts">
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { onMount } from 'svelte';

	// Per-install FTP hostname (from panel settings; never a hardcoded domain).
	let ftpHost = $state(typeof window !== 'undefined' ? window.location.hostname : '');
	onMount(async () => {
		try {
			const res = await fetch('/api/v1/branding/panel-urls');
			if (res.ok) {
				const data = await res.json();
				if (data.hostname) ftpHost = data.hostname;
			}
		} catch {
			// keep window hostname fallback
		}
	});
	import { toast } from 'svelte-sonner';
	import {
		Server,
		Plus,
		Pencil,
		Trash2,
		Loader2,
		UserPlus,
		Shield,
		Info
	} from '@lucide/svelte';
	import { ftpApi } from '$lib/api/ftp';
	import type { FtpAccount, CreateFtpAccountRequest, UpdateFtpAccountRequest } from '$lib/types';
	import { relativeTime } from '$lib/utils/format';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import PasswordInput from '$lib/components/common/password-input.svelte';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Switch } from '$lib/components/ui/switch';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';

	// ── State ──────────────────────────────────────────────────────────
	let accounts: FtpAccount[] = $state([]);
	let loading = $state(true);

	// Create dialog
	let createDialogOpen = $state(false);
	let createLoading = $state(false);
	let newUsername = $state('');
	let newPassword = $state('');
	let newDirectory = $state('');
	let newQuotaMb = $state('');

	// Edit dialog
	let editDialogOpen = $state(false);
	let editLoading = $state(false);
	let editingAccount: FtpAccount | null = $state(null);
	let editPassword = $state('');
	let editDirectory = $state('');
	let editQuotaMb = $state('');
	let editIsActive = $state(true);

	// Delete dialog
	let deleteDialogOpen = $state(false);
	let accountToDelete: FtpAccount | null = $state(null);

	// ── Derived stats ──────────────────────────────────────────────────
	let totalAccounts = $derived(accounts.length);
	let activeAccounts = $derived(accounts.filter((a) => a.is_active).length);
	let inactiveAccounts = $derived(accounts.filter((a) => !a.is_active).length);
	let totalQuotaMb = $derived(accounts.reduce((sum, a) => sum + (a.quota_mb ?? 0), 0));

	// ── Validation ─────────────────────────────────────────────────────
	let usernameValid = $derived(
		/^[a-zA-Z][a-zA-Z0-9_.-]*$/.test(newUsername) && newUsername.length >= 2 && newUsername.length <= 32
	);
	let passwordValid = $derived(newPassword.length >= 8 && newPassword.length <= 128);
	let quotaValid = $derived(
		newQuotaMb === '' || (Number(newQuotaMb) > 0 && Number.isFinite(Number(newQuotaMb)))
	);
	let createFormValid = $derived(
		newUsername.length > 0 && usernameValid && passwordValid && quotaValid
	);

	let editPasswordValid = $derived(editPassword.length === 0 || editPassword.length >= 8);
	let editQuotaValid = $derived(
		editQuotaMb === '' || (Number(editQuotaMb) > 0 && Number.isFinite(Number(editQuotaMb)))
	);
	let editFormValid = $derived.by(() => {
		if (!editingAccount) return false;
		if (editPassword.length > 0 && !editPasswordValid) return false;
		if (!editQuotaValid) return false;
		// Must have at least one change
		const dirChanged = editDirectory !== editingAccount.home_directory;
		const quotaChanged = editQuotaMb !== String(editingAccount.quota_mb ?? 0);
		const activeChanged = editIsActive !== editingAccount.is_active;
		const hasPassword = editPassword.length >= 8;
		if (!dirChanged && !quotaChanged && !activeChanged && !hasPassword) return false;
		return true;
	});

	// ── Data loading ───────────────────────────────────────────────────
	async function loadAccounts() {
		loading = true;
		try {
			accounts = await ftpApi.list();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load FTP accounts');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAccounts();
	});

	// ── Create account ─────────────────────────────────────────────────
	function resetCreateForm() {
		newUsername = '';
		newPassword = '';
		newDirectory = '';
		newQuotaMb = '';
	}

	function openCreateDialog() {
		resetCreateForm();
		createDialogOpen = true;
	}

	async function handleCreate() {
		if (!createFormValid) return;

		createLoading = true;
		try {
			const request: CreateFtpAccountRequest = {
				username: newUsername.trim(),
				password: newPassword
			};
			if (newDirectory.trim()) {
				request.directory = newDirectory.trim();
			}
			if (newQuotaMb !== '' && Number(newQuotaMb) > 0) {
				request.quota_mb = Number(newQuotaMb);
			}
			await ftpApi.create(request);
			toast.success(`FTP account "${newUsername.trim()}" created successfully`);
			createDialogOpen = false;
			await loadAccounts();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to create FTP account');
		} finally {
			createLoading = false;
		}
	}

	// ── Edit account ───────────────────────────────────────────────────
	function openEditDialog(account: FtpAccount) {
		editingAccount = account;
		editPassword = '';
		editDirectory = account.home_directory;
		editQuotaMb = String(account.quota_mb ?? 0);
		editIsActive = account.is_active;
		editDialogOpen = true;
	}

	async function handleEdit() {
		if (!editingAccount || !editFormValid) return;

		editLoading = true;
		try {
			const request: UpdateFtpAccountRequest = {};
			if (editPassword.length >= 8) {
				request.password = editPassword;
			}
			if (editDirectory !== editingAccount.home_directory) {
				request.directory = editDirectory;
			}
			if (editQuotaMb !== String(editingAccount.quota_mb ?? 0)) {
				request.quota_mb = Number(editQuotaMb);
			}
			if (editIsActive !== editingAccount.is_active) {
				request.is_active = editIsActive;
			}
			await ftpApi.update(editingAccount.id, request);
			toast.success(`FTP account "${editingAccount.username}" updated successfully`);
			editDialogOpen = false;
			editingAccount = null;
			await loadAccounts();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update FTP account');
		} finally {
			editLoading = false;
		}
	}

	// ── Delete account ─────────────────────────────────────────────────
	function openDeleteDialog(account: FtpAccount) {
		accountToDelete = account;
		deleteDialogOpen = true;
	}

	async function handleDelete() {
		if (!accountToDelete) return;

		try {
			await ftpApi.delete(accountToDelete.id);
			toast.success(`FTP account "${accountToDelete.username}" deleted successfully`);
			accountToDelete = null;
			await loadAccounts();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete FTP account');
			throw err;
		}
	}
</script>

<svelte:head>
	<title>{pageTitle('FTP Accounts', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<!-- Header -->
	<PageHeader title="FTP Accounts" description="Manage FTP accounts for file transfers.">
		{#snippet actions()}
			<Button onclick={openCreateDialog}>
				<Plus class="mr-2 h-4 w-4" />
				Create FTP Account
			</Button>
		{/snippet}
	</PageHeader>

	{#if loading}
		<!-- Loading skeletons -->
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			{#each Array(4) as _, i (i)}
				<Skeleton class="h-24 w-full" />
			{/each}
		</div>
		<Skeleton class="h-64 w-full" />
	{:else}
		<!-- Summary stats -->
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-primary/10 p-2">
						<Server class="h-5 w-5 text-primary" />
					</div>
					<div>
						<p class="text-2xl font-bold">{totalAccounts}</p>
						<p class="text-sm text-muted-foreground">Total Accounts</p>
					</div>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-emerald-500/10 p-2">
						<UserPlus class="h-5 w-5 text-emerald-500" />
					</div>
					<div>
						<p class="text-2xl font-bold">{activeAccounts}</p>
						<p class="text-sm text-muted-foreground">Active Accounts</p>
					</div>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-amber-500/10 p-2">
						<Shield class="h-5 w-5 text-amber-500" />
					</div>
					<div>
						<p class="text-2xl font-bold">{inactiveAccounts}</p>
						<p class="text-sm text-muted-foreground">Inactive Accounts</p>
					</div>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-blue-500/10 p-2">
						<Info class="h-5 w-5 text-blue-500" />
					</div>
					<div>
						<p class="text-2xl font-bold">
							{totalQuotaMb > 0 ? totalQuotaMb : 0}
							<span class="text-sm font-normal text-muted-foreground">MB</span>
						</p>
						<p class="text-sm text-muted-foreground">Total Quota</p>
					</div>
				</Card.Content>
			</Card.Root>
		</div>

		<!-- Account list or empty state -->
		{#if accounts.length === 0}
			<EmptyState
				icon={Server}
				title="No FTP accounts"
				description="Create your first FTP account to enable file transfer access."
			>
				{#snippet actions()}
					<Button onclick={openCreateDialog}>
						<Plus class="mr-2 h-4 w-4" />
						Create FTP Account
					</Button>
				{/snippet}
			</EmptyState>
		{:else}
			<Card.Root>
				<Card.Header>
					<Card.Title>All FTP Accounts</Card.Title>
					<Card.Description>
						Your FTP accounts and their configuration.
					</Card.Description>
				</Card.Header>
				<Card.Content>
					<div class="rounded-md border overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Username</Table.Head>
									<Table.Head>Directory</Table.Head>
									<Table.Head>Quota (MB)</Table.Head>
									<Table.Head>Status</Table.Head>
									<Table.Head>Created</Table.Head>
									<Table.Head class="w-[100px]">Actions</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each accounts as account (account.id)}
									<Table.Row>
										<Table.Cell class="font-medium">{account.username}</Table.Cell>
										<Table.Cell class="max-w-[200px] truncate text-sm text-muted-foreground" title={account.home_directory}>
											{account.home_directory}
										</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground">
											{account.quota_mb > 0 ? `${account.quota_mb} MB` : 'Unlimited'}
										</Table.Cell>
										<Table.Cell>
											{#if account.is_active}
												<Badge variant="default" class="bg-emerald-500/15 text-emerald-600 hover:bg-emerald-500/20 dark:text-emerald-400">
													Active
												</Badge>
											{:else}
												<Badge variant="secondary">Inactive</Badge>
											{/if}
										</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground">
											{account.created_at ? relativeTime(account.created_at) : '---'}
										</Table.Cell>
										<Table.Cell>
											<div class="flex items-center gap-1">
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													title="Edit"
													onclick={() => openEditDialog(account)}
												>
													<Pencil class="h-3.5 w-3.5" />
													<span class="sr-only">Edit {account.username}</span>
												</Button>
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8 text-destructive hover:text-destructive"
													title="Delete"
													onclick={() => openDeleteDialog(account)}
												>
													<Trash2 class="h-3.5 w-3.5" />
													<span class="sr-only">Delete {account.username}</span>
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

		<!-- Connection Info -->
		<Card.Root>
			<Card.Header>
				<Card.Title class="flex items-center gap-2">
					<Info class="h-5 w-5 text-muted-foreground" />
					Connection Information
				</Card.Title>
				<Card.Description>
					Use these settings to connect with your FTP client.
				</Card.Description>
			</Card.Header>
			<Card.Content>
				<div class="grid gap-4 sm:grid-cols-3">
					<div class="space-y-1">
						<p class="text-sm font-medium text-muted-foreground">Hostname</p>
						<p class="font-mono text-sm">{ftpHost}</p>
					</div>
					<div class="space-y-1">
						<p class="text-sm font-medium text-muted-foreground">Port</p>
						<p class="font-mono text-sm">21</p>
					</div>
					<div class="space-y-1">
						<p class="text-sm font-medium text-muted-foreground">Encryption</p>
						<Badge variant="outline">TLS Available</Badge>
					</div>
				</div>
			</Card.Content>
		</Card.Root>
	{/if}
</div>

<!-- Create FTP Account Dialog -->
<Dialog.Root bind:open={createDialogOpen}>
	<Dialog.Content class="sm:max-w-[425px]">
		<Dialog.Header>
			<Dialog.Title>Create FTP Account</Dialog.Title>
			<Dialog.Description>
				Create a new FTP account for file transfer access.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="ftp-username">Username</Label>
				<Input
					id="ftp-username"
					placeholder="ftpuser"
					bind:value={newUsername}
					disabled={createLoading}
				/>
				{#if newUsername.length > 0 && !usernameValid}
					<p class="text-xs text-destructive">
						Must start with a letter, contain only letters/digits/underscores/dots/hyphens, 2-32 chars.
					</p>
				{/if}
			</div>
			<div class="grid gap-2">
				<Label for="ftp-password">Password</Label>
				<PasswordInput
					id="ftp-password"
					placeholder="Minimum 8 characters"
					bind:value={newPassword}
					disabled={createLoading}
				/>
				{#if newPassword.length > 0 && !passwordValid}
					<p class="text-xs text-destructive">
						Password must be at least 8 characters.
					</p>
				{/if}
			</div>
			<div class="grid gap-2">
				<Label for="ftp-directory">Directory <span class="text-muted-foreground">(optional)</span></Label>
				<Input
					id="ftp-directory"
					placeholder="/home/user/public_html"
					bind:value={newDirectory}
					disabled={createLoading}
				/>
				<p class="text-xs text-muted-foreground">
					Leave blank for home root.
				</p>
			</div>
			<div class="grid gap-2">
				<Label for="ftp-quota">Quota MB <span class="text-muted-foreground">(optional)</span></Label>
				<Input
					id="ftp-quota"
					type="number"
					placeholder="0 for unlimited"
					bind:value={newQuotaMb}
					disabled={createLoading}
				/>
				{#if newQuotaMb !== '' && !quotaValid}
					<p class="text-xs text-destructive">
						Quota must be a positive number.
					</p>
				{/if}
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (createDialogOpen = false)} disabled={createLoading}>
				Cancel
			</Button>
			<Button onclick={handleCreate} disabled={createLoading || !createFormValid}>
				{#if createLoading}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
					Creating...
				{:else}
					Create Account
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Edit FTP Account Dialog -->
<Dialog.Root bind:open={editDialogOpen}>
	<Dialog.Content class="sm:max-w-[425px]">
		<Dialog.Header>
			<Dialog.Title>Edit FTP Account</Dialog.Title>
			<Dialog.Description>
				Update settings for
				<span class="font-medium">{editingAccount?.username ?? ''}</span>.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="edit-ftp-password">New Password</Label>
				<PasswordInput
					id="edit-ftp-password"
					placeholder="Leave blank to keep current"
					bind:value={editPassword}
					disabled={editLoading}
				/>
				{#if editPassword.length > 0 && !editPasswordValid}
					<p class="text-xs text-destructive">
						Password must be at least 8 characters.
					</p>
				{/if}
			</div>
			<div class="grid gap-2">
				<Label for="edit-ftp-directory">Directory</Label>
				<Input
					id="edit-ftp-directory"
					placeholder="/home/user/public_html"
					bind:value={editDirectory}
					disabled={editLoading}
				/>
			</div>
			<div class="grid gap-2">
				<Label for="edit-ftp-quota">Quota MB</Label>
				<Input
					id="edit-ftp-quota"
					type="number"
					placeholder="0 for unlimited"
					bind:value={editQuotaMb}
					disabled={editLoading}
				/>
				{#if editQuotaMb !== '' && !editQuotaValid}
					<p class="text-xs text-destructive">
						Quota must be a positive number.
					</p>
				{/if}
			</div>
			<div class="flex items-center justify-between gap-4">
				<div class="space-y-0.5">
					<Label for="edit-ftp-active">Active</Label>
					<p class="text-xs text-muted-foreground">
						Enable or disable this FTP account.
					</p>
				</div>
				<Switch
					id="edit-ftp-active"
					bind:checked={editIsActive}
					disabled={editLoading}
				/>
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (editDialogOpen = false)} disabled={editLoading}>
				Cancel
			</Button>
			<Button onclick={handleEdit} disabled={editLoading || !editFormValid}>
				{#if editLoading}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
					Saving...
				{:else}
					Save Changes
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Delete Confirmation Dialog -->
<ConfirmDialog
	bind:open={deleteDialogOpen}
	title="Delete FTP Account"
	description="Are you sure you want to delete the FTP account &quot;{accountToDelete?.username ?? ''}&quot;? This will permanently remove the account and revoke all FTP access. This action cannot be undone."
	confirmLabel="Delete"
	onConfirm={handleDelete}
/>
