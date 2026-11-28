<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		Lock,
		Plus,
		Pencil,
		Trash2,
		Loader2,
		Globe,
		Users,
		UserPlus,
		ShieldCheck,
		FolderLock
	} from '@lucide/svelte';
	import { domainsApi } from '$lib/api/domains';
	import { directoryPrivacyApi } from '$lib/api/directory-privacy';
	import { getWebServer } from '$lib/stores/web-server';
	import type {
		Domain,
		DirectoryPrivacy,
		DirectoryPrivacyUser,
		CreateDirectoryPrivacyRequest,
		UpdateDirectoryPrivacyRequest,
		AddDirectoryUserRequest
	} from '$lib/types';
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
	import * as Select from '$lib/components/ui/select';
	import * as Dialog from '$lib/components/ui/dialog';

	// ── State ──────────────────────────────────────────────────────────
	let domains: Domain[] = $state([]);
	let selectedDomainId = $state('');
	let directories: DirectoryPrivacy[] = $state([]);
	let loading = $state(true);
	let dataLoading = $state(false);

	// Create dialog
	let createDialogOpen = $state(false);
	let createLoading = $state(false);
	let newDirPath = $state('');
	/** MiraServe: one password for the whole site, never a single folder. */
	let wholeSiteOnly = $state(false);
	let newRealmName = $state('Restricted Area');

	// Edit dialog
	let editDialogOpen = $state(false);
	let editLoading = $state(false);
	let editingDir: DirectoryPrivacy | null = $state(null);
	let editRealmName = $state('');
	let editIsActive = $state(true);

	// Delete dialog
	let deleteDialogOpen = $state(false);
	let dirToDelete: DirectoryPrivacy | null = $state(null);

	// Manage users
	let managingDir: DirectoryPrivacy | null = $state(null);
	let dirUsers: DirectoryPrivacyUser[] = $state([]);
	let usersLoading = $state(false);
	let addUserUsername = $state('');
	let addUserPassword = $state('');
	let addUserLoading = $state(false);

	// Delete user dialog
	let deleteUserDialogOpen = $state(false);
	let userToDelete: DirectoryPrivacyUser | null = $state(null);

	// ── Derived stats ──────────────────────────────────────────────────
	let totalDirs = $derived(directories.length);
	let activeDirs = $derived(directories.filter((d) => d.is_active).length);
	let selectedDomain = $derived(domains.find((d) => d.id === selectedDomainId));

	// ── Validation ─────────────────────────────────────────────────────
	let createFormValid = $derived(
		newDirPath.trim().length > 0 && newRealmName.trim().length > 0
	);
	let editFormValid = $derived(editRealmName.trim().length > 0);
	let addUserFormValid = $derived(
		addUserUsername.trim().length > 0 && addUserPassword.length >= 8
	);

	// ── Data loading ───────────────────────────────────────────────────
	async function loadDomains() {
		loading = true;
		try {
			domains = await domainsApi.listMine();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load domains');
		} finally {
			loading = false;
		}
	}

	async function loadDirectories() {
		if (!selectedDomainId) return;
		dataLoading = true;
		try {
			directories = await directoryPrivacyApi.list(selectedDomainId);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load protected directories');
			directories = [];
		} finally {
			dataLoading = false;
		}
	}

	function handleDomainChange(domainId: string) {
		selectedDomainId = domainId;
		directories = [];
		managingDir = null;
		dirUsers = [];
		loadDirectories();
	}

	onMount(() => {
		loadDomains();
		getWebServer().then((info) => {
			wholeSiteOnly = info.server === 'miraserve' && info.whole_site_privacy_only === true;
		});
	});

	// ── Create directory protection ────────────────────────────────────
	function resetCreateForm() {
		newDirPath = wholeSiteOnly ? '/' : '';
		newRealmName = 'Restricted Area';
	}

	function openCreateDialog() {
		resetCreateForm();
		createDialogOpen = true;
	}

	async function handleCreate() {
		if (!createFormValid || !selectedDomainId) return;

		createLoading = true;
		try {
			const request: CreateDirectoryPrivacyRequest = {
				directory_path: newDirPath.trim(),
				realm_name: newRealmName.trim()
			};
			await directoryPrivacyApi.create(selectedDomainId, request);
			toast.success(`Directory "${newDirPath.trim()}" protected successfully`);
			createDialogOpen = false;
			await loadDirectories();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to protect directory');
		} finally {
			createLoading = false;
		}
	}

	// ── Edit directory protection ──────────────────────────────────────
	function openEditDialog(dir: DirectoryPrivacy) {
		editingDir = dir;
		editRealmName = dir.realm_name;
		editIsActive = dir.is_active;
		editDialogOpen = true;
	}

	async function handleEdit() {
		if (!editingDir || !editFormValid || !selectedDomainId) return;

		editLoading = true;
		try {
			const request: UpdateDirectoryPrivacyRequest = {
				realm_name: editRealmName.trim(),
				is_active: editIsActive
			};
			await directoryPrivacyApi.update(selectedDomainId, editingDir.id, request);
			toast.success(`Directory "${editingDir.directory_path}" updated successfully`);
			editDialogOpen = false;
			editingDir = null;
			await loadDirectories();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update directory protection');
		} finally {
			editLoading = false;
		}
	}

	// ── Delete directory protection ────────────────────────────────────
	function openDeleteDialog(dir: DirectoryPrivacy) {
		dirToDelete = dir;
		deleteDialogOpen = true;
	}

	async function handleDelete() {
		if (!dirToDelete || !selectedDomainId) return;

		try {
			await directoryPrivacyApi.delete(selectedDomainId, dirToDelete.id);
			toast.success(`Directory protection for "${dirToDelete.directory_path}" removed`);
			// If we were managing this directory's users, close that panel
			if (managingDir?.id === dirToDelete.id) {
				managingDir = null;
				dirUsers = [];
			}
			dirToDelete = null;
			await loadDirectories();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete directory protection');
			throw err;
		}
	}

	// ── Manage users ───────────────────────────────────────────────────
	async function openManageUsers(dir: DirectoryPrivacy) {
		managingDir = dir;
		dirUsers = [];
		addUserUsername = '';
		addUserPassword = '';
		await loadUsers(dir.id);
	}

	async function loadUsers(dirId: string) {
		if (!selectedDomainId) return;
		usersLoading = true;
		try {
			dirUsers = await directoryPrivacyApi.listUsers(selectedDomainId, dirId);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load users');
			dirUsers = [];
		} finally {
			usersLoading = false;
		}
	}

	async function handleAddUser() {
		if (!managingDir || !addUserFormValid || !selectedDomainId) return;

		addUserLoading = true;
		try {
			const request: AddDirectoryUserRequest = {
				username: addUserUsername.trim(),
				password: addUserPassword
			};
			await directoryPrivacyApi.addUser(selectedDomainId, managingDir.id, request);
			toast.success(`User "${addUserUsername.trim()}" added successfully`);
			addUserUsername = '';
			addUserPassword = '';
			await loadUsers(managingDir.id);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to add user');
		} finally {
			addUserLoading = false;
		}
	}

	function openDeleteUserDialog(user: DirectoryPrivacyUser) {
		userToDelete = user;
		deleteUserDialogOpen = true;
	}

	async function handleDeleteUser() {
		if (!userToDelete || !managingDir || !selectedDomainId) return;

		try {
			await directoryPrivacyApi.removeUser(selectedDomainId, managingDir.id, userToDelete.id);
			toast.success(`User "${userToDelete.username}" removed`);
			userToDelete = null;
			await loadUsers(managingDir.id);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to remove user');
			throw err;
		}
	}

	function closeManageUsers() {
		managingDir = null;
		dirUsers = [];
	}
</script>

<svelte:head>
	<title>Directory Privacy - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<!-- Header -->
	<PageHeader
		title="Directory Privacy"
		description={wholeSiteOnly
			? 'Password protect a whole site (MiraServe protects whole sites only).'
			: 'Password protect directories on your domains.'}
	>
		{#snippet actions()}
			<Button onclick={openCreateDialog} disabled={!selectedDomainId}>
				<Plus class="mr-2 h-4 w-4" />
				Protect Directory
			</Button>
		{/snippet}
	</PageHeader>

	{#if loading}
		<Skeleton class="h-10 w-64" />
		<Skeleton class="h-64 w-full" />
	{:else}
		<!-- Domain selector -->
		<Card.Root>
			<Card.Content>
				<div class="flex items-center gap-4">
					<Label class="whitespace-nowrap font-medium">Domain</Label>
					<Select.Root
						type="single"
						value={selectedDomainId}
						onValueChange={handleDomainChange}
					>
						<Select.Trigger class="w-full max-w-sm">
							{selectedDomain?.domain ?? 'Select a domain'}
						</Select.Trigger>
						<Select.Content>
							{#each domains as d (d.id)}
								<Select.Item value={d.id}>{d.domain}</Select.Item>
							{:else}
								<div class="px-2 py-1.5 text-sm text-muted-foreground">No domains yet</div>
							{/each}
						</Select.Content>
					</Select.Root>
				</div>
			</Card.Content>
		</Card.Root>

		{#if domains.length === 0}
			<EmptyState
				icon={Globe}
				title="No domains yet"
				description="Add a domain first, then come back here."
			>
				{#snippet actions()}
					<Button href="/domains">Add a domain</Button>
				{/snippet}
			</EmptyState>
		{:else if !selectedDomainId}
			<EmptyState
				icon={Globe}
				title="Select a domain"
				description="Choose a domain above to manage directory privacy."
			/>
		{:else if dataLoading}
			<div class="grid gap-4 sm:grid-cols-2">
				{#each Array(2) as _, i (i)}
					<Skeleton class="h-24 w-full" />
				{/each}
			</div>
			<Skeleton class="h-64 w-full" />
		{:else}
			<!-- Summary stats -->
			<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
				<Card.Root>
					<Card.Content class="flex items-center gap-3">
						<div class="rounded-lg bg-primary/10 p-2">
							<FolderLock class="h-5 w-5 text-primary" />
						</div>
						<div>
							<p class="text-2xl font-bold">{totalDirs}</p>
							<p class="text-sm text-muted-foreground">Protected Directories</p>
						</div>
					</Card.Content>
				</Card.Root>
				<Card.Root>
					<Card.Content class="flex items-center gap-3">
						<div class="rounded-lg bg-emerald-500/10 p-2">
							<ShieldCheck class="h-5 w-5 text-emerald-500" />
						</div>
						<div>
							<p class="text-2xl font-bold">{activeDirs}</p>
							<p class="text-sm text-muted-foreground">Active</p>
						</div>
					</Card.Content>
				</Card.Root>
				<Card.Root>
					<Card.Content class="flex items-center gap-3">
						<div class="rounded-lg bg-amber-500/10 p-2">
							<Lock class="h-5 w-5 text-amber-500" />
						</div>
						<div>
							<p class="text-2xl font-bold">{totalDirs - activeDirs}</p>
							<p class="text-sm text-muted-foreground">Inactive</p>
						</div>
					</Card.Content>
				</Card.Root>
			</div>

			<!-- Directories table or empty state -->
			{#if directories.length === 0}
				<EmptyState
					icon={FolderLock}
					title="No protected directories"
					description="Protect your first directory for {selectedDomain?.domain ?? 'this domain'}."
				>
					{#snippet actions()}
						<Button onclick={openCreateDialog}>
							<Plus class="mr-2 h-4 w-4" />
							Protect Directory
						</Button>
					{/snippet}
				</EmptyState>
			{:else}
				<Card.Root>
					<Card.Header>
						<Card.Title>Protected Directories</Card.Title>
						<Card.Description>
							Password-protected directories for <span class="font-medium">{selectedDomain?.domain}</span>.
						</Card.Description>
					</Card.Header>
					<Card.Content>
						<div class="rounded-md border overflow-x-auto">
							<Table.Root>
								<Table.Header>
									<Table.Row>
										<Table.Head>Directory Path</Table.Head>
										<Table.Head>Realm Name</Table.Head>
										<Table.Head>Status</Table.Head>
										<Table.Head class="w-[180px]">Actions</Table.Head>
									</Table.Row>
								</Table.Header>
								<Table.Body>
									{#each directories as dir (dir.id)}
										<Table.Row>
											<Table.Cell class="font-mono text-sm">{dir.directory_path}</Table.Cell>
											<Table.Cell class="text-sm text-muted-foreground">{dir.realm_name}</Table.Cell>
											<Table.Cell>
												{#if dir.is_active}
													<Badge variant="default" class="bg-emerald-500/15 text-emerald-600 hover:bg-emerald-500/20 dark:text-emerald-400">
														Active
													</Badge>
												{:else}
													<Badge variant="secondary">Inactive</Badge>
												{/if}
											</Table.Cell>
											<Table.Cell>
												<div class="flex items-center gap-1">
													<Button
														variant="ghost"
														size="icon"
														class="h-8 w-8"
														title="Manage Users"
														onclick={() => openManageUsers(dir)}
													>
														<Users class="h-3.5 w-3.5" />
														<span class="sr-only">Manage users for {dir.directory_path}</span>
													</Button>
													<Button
														variant="ghost"
														size="icon"
														class="h-8 w-8"
														title="Edit"
														onclick={() => openEditDialog(dir)}
													>
														<Pencil class="h-3.5 w-3.5" />
														<span class="sr-only">Edit {dir.directory_path}</span>
													</Button>
													<Button
														variant="ghost"
														size="icon"
														class="h-8 w-8 text-destructive hover:text-destructive"
														title="Delete"
														onclick={() => openDeleteDialog(dir)}
													>
														<Trash2 class="h-3.5 w-3.5" />
														<span class="sr-only">Delete {dir.directory_path}</span>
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

				<!-- Manage Users Panel -->
				{#if managingDir}
					<Card.Root>
						<Card.Header>
							<div class="flex items-center justify-between">
								<div>
									<Card.Title class="flex items-center gap-2">
										<Users class="h-5 w-5" />
										Users for {managingDir.directory_path}
									</Card.Title>
									<Card.Description>
										Manage authorized users for this protected directory.
									</Card.Description>
								</div>
								<Button variant="outline" size="sm" onclick={closeManageUsers}>
									Close
								</Button>
							</div>
						</Card.Header>
						<Card.Content class="space-y-6">
							<!-- Add user form -->
							<div class="flex flex-col gap-4 rounded-lg border p-4 sm:flex-row sm:items-end">
								<div class="grid flex-1 gap-2">
									<Label for="add-username">Username</Label>
									<Input
										id="add-username"
										placeholder="username"
										bind:value={addUserUsername}
										disabled={addUserLoading}
									/>
								</div>
								<div class="grid flex-1 gap-2">
									<Label for="add-password">Password</Label>
									<PasswordInput
										id="add-password"
										placeholder="Minimum 8 characters"
										bind:value={addUserPassword}
										disabled={addUserLoading}
									/>
								</div>
								<Button
									onclick={handleAddUser}
									disabled={addUserLoading || !addUserFormValid}
									class="sm:w-auto"
								>
									{#if addUserLoading}
										<Loader2 class="mr-2 h-4 w-4 animate-spin" />
										Adding...
									{:else}
										<UserPlus class="mr-2 h-4 w-4" />
										Add User
									{/if}
								</Button>
							</div>

							<!-- Users table -->
							{#if usersLoading}
								<Skeleton class="h-32 w-full" />
							{:else if dirUsers.length === 0}
								<div class="py-8 text-center">
									<Users class="mx-auto mb-2 h-8 w-8 text-muted-foreground" />
									<p class="text-sm text-muted-foreground">No users added yet. Add a user above to get started.</p>
								</div>
							{:else}
								<div class="rounded-md border overflow-x-auto">
									<Table.Root>
										<Table.Header>
											<Table.Row>
												<Table.Head>Username</Table.Head>
												<Table.Head>Added</Table.Head>
												<Table.Head class="w-[80px]">Actions</Table.Head>
											</Table.Row>
										</Table.Header>
										<Table.Body>
											{#each dirUsers as user (user.id)}
												<Table.Row>
													<Table.Cell class="font-medium">{user.username}</Table.Cell>
													<Table.Cell class="text-sm text-muted-foreground">
														{new Date(user.created_at).toLocaleDateString()}
													</Table.Cell>
													<Table.Cell>
														<Button
															variant="ghost"
															size="icon"
															class="h-8 w-8 text-destructive hover:text-destructive"
															title="Remove user"
															onclick={() => openDeleteUserDialog(user)}
														>
															<Trash2 class="h-3.5 w-3.5" />
															<span class="sr-only">Remove {user.username}</span>
														</Button>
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
		{/if}
	{/if}
</div>

<!-- Create Directory Protection Dialog -->
<Dialog.Root bind:open={createDialogOpen}>
	<Dialog.Content class="sm:max-w-[425px]">
		<Dialog.Header>
			<Dialog.Title>Protect Directory</Dialog.Title>
			<Dialog.Description>
				Add password protection to a directory on <span class="font-medium">{selectedDomain?.domain ?? ''}</span>.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="dir-path">{wholeSiteOnly ? 'Protects' : 'Directory Path'}</Label>
				{#if wholeSiteOnly}
					<Input id="dir-path" value="/ (the whole site)" disabled />
					<p class="text-xs text-muted-foreground">
						MiraServe protects the <span class="font-medium">whole site</span> with one password.
						Protecting a single folder needs the Nginx web server.
					</p>
				{:else}
					<Input
						id="dir-path"
						placeholder="/admin"
						bind:value={newDirPath}
						disabled={createLoading}
					/>
					<p class="text-xs text-muted-foreground">
						Path relative to the document root.
					</p>
				{/if}
			</div>
			<div class="grid gap-2">
				<Label for="realm-name">Realm Name</Label>
				<Input
					id="realm-name"
					placeholder="Restricted Area"
					bind:value={newRealmName}
					disabled={createLoading}
				/>
				<p class="text-xs text-muted-foreground">
					The name shown in the browser's authentication prompt.
				</p>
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
					Protect Directory
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Edit Directory Protection Dialog -->
<Dialog.Root bind:open={editDialogOpen}>
	<Dialog.Content class="sm:max-w-[425px]">
		<Dialog.Header>
			<Dialog.Title>Edit Directory Protection</Dialog.Title>
			<Dialog.Description>
				Update protection settings for
				<span class="font-medium">{editingDir?.directory_path ?? ''}</span>.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="edit-realm-name">Realm Name</Label>
				<Input
					id="edit-realm-name"
					placeholder="Restricted Area"
					bind:value={editRealmName}
					disabled={editLoading}
				/>
			</div>
			<div class="flex items-center justify-between gap-4">
				<div class="space-y-0.5">
					<Label for="edit-active">Active</Label>
					<p class="text-xs text-muted-foreground">
						Enable or disable protection for this directory.
					</p>
				</div>
				<Switch
					id="edit-active"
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

<!-- Delete Directory Confirmation Dialog -->
<ConfirmDialog
	bind:open={deleteDialogOpen}
	title="Remove Directory Protection"
	description="Are you sure you want to remove protection from &quot;{dirToDelete?.directory_path ?? ''}&quot;? All associated users will be deleted. This action cannot be undone."
	confirmLabel="Delete"
	onConfirm={handleDelete}
/>

<!-- Delete User Confirmation Dialog -->
<ConfirmDialog
	bind:open={deleteUserDialogOpen}
	title="Remove User"
	description="Are you sure you want to remove the user &quot;{userToDelete?.username ?? ''}&quot; from this protected directory?"
	confirmLabel="Remove"
	onConfirm={handleDeleteUser}
/>
