<script lang="ts">
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		Database,
		Plus,
		Trash2,
		RefreshCw,
		Pencil,
		Globe,
		HardDrive,
		Loader2,
		Table2,
		Users,
		Check,
		ChevronRight,
		Wand2
	} from '@lucide/svelte';
	import { databasesApi } from '$lib/api/databases';
	import type {
		ManagedDatabase,
		CreateDatabaseRequest,
		UpdateDatabaseRequest,
		DatabaseUser,
		CreateDbUserRequest,
		UpdateDbUserRequest,
		UserGrant,
		GrantUserRequest,
		DatabaseWizardRequest
	} from '$lib/types';
	import { relativeTime } from '$lib/utils/format';
	import { auth } from '$lib/stores/auth';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import PrefixedInput from '$lib/components/databases/prefixed-input.svelte';
	import PrivilegeSelector from '$lib/components/databases/privilege-selector.svelte';
	import PasswordInput from '$lib/components/common/password-input.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Switch } from '$lib/components/ui/switch';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Tabs from '$lib/components/ui/tabs';

	// ── Shared state ──────────────────────────────────────────────────
	let databases: ManagedDatabase[] = $state([]);
	let dbUsers: DatabaseUser[] = $state([]);
	let loading = $state(true);
	let activeTab = $state('databases');
	let engineFilter: 'mysql' | 'postgresql' = $state('mysql');

	let prefix = $derived(($auth.user?.system_username ?? 'usr') + '_');

	// ── Derived stats ─────────────────────────────────────────────────
	let totalDatabases = $derived(databases.length);
	let mysqlDatabases = $derived(databases.filter((db) => db.db_type === 'mysql').length);
	let pgDatabases = $derived(databases.filter((db) => db.db_type === 'postgresql').length);
	let remoteAccessCount = $derived(databases.filter((db) => db.remote_access === true).length);
	let totalSizeMb = $derived(databases.reduce((sum, db) => sum + (db.size_mb ?? 0), 0));

	// ── Filtered by engine ────────────────────────────────────────────
	let filteredDatabases = $derived(databases.filter((db) => db.db_type === engineFilter));
	let filteredDbUsers = $derived(dbUsers.filter((u) => u.db_type === engineFilter));
	let filteredTotalDatabases = $derived(filteredDatabases.length);
	let filteredRemoteAccessCount = $derived(filteredDatabases.filter((db) => db.remote_access === true).length);
	let filteredTotalSizeMb = $derived(filteredDatabases.reduce((sum, db) => sum + (db.size_mb ?? 0), 0));

	// ── Create database dialog ────────────────────────────────────────
	let createDbDialogOpen = $state(false);
	let createDbLoading = $state(false);
	let newDbType: 'mysql' | 'postgresql' = $state('mysql');
	let newDbName = $state('');
	let newDbPassword = $state('');
	let newDbPostgis = $state(false);

	let dbNameValid = $derived(
		/^[a-zA-Z][a-zA-Z0-9_]*$/.test(newDbName) && newDbName.length <= 48
	);
	let dbPasswordValid = $derived(newDbPassword.length >= 8 && newDbPassword.length <= 128);
	let createDbFormValid = $derived(newDbName.length > 0 && dbNameValid && dbPasswordValid);

	// ── Edit database dialog ──────────────────────────────────────────
	let editDbDialogOpen = $state(false);
	let editDbLoading = $state(false);
	let editingDb: ManagedDatabase | null = $state(null);
	let editDbPassword = $state('');
	let editDbRemoteAccess = $state(false);

	let editDbPasswordValid = $derived(editDbPassword.length === 0 || editDbPassword.length >= 8);
	let editDbFormValid = $derived.by(() => {
		if (!editingDb) return false;
		const hasPassword = editDbPassword.length >= 8;
		if (editingDb.db_type === 'postgresql') {
			// PostgreSQL: only password changes are supported
			if (editDbPassword.length === 0) return false;
			if (!editDbPasswordValid) return false;
			return true;
		}
		const remoteChanged = editDbRemoteAccess !== (editingDb.remote_access ?? false);
		if (editDbRemoteAccess && !(editingDb.remote_access ?? false) && !hasPassword) return false;
		if (!remoteChanged && editDbPassword.length === 0) return false;
		if (editDbPassword.length > 0 && !editDbPasswordValid) return false;
		return true;
	});

	// ── Delete database dialog ────────────────────────────────────────
	let deleteDbDialogOpen = $state(false);
	let dbToDelete: ManagedDatabase | null = $state(null);

	// ── Refresh size tracking ─────────────────────────────────────────
	let refreshingIds = $state<Set<string>>(new Set());

	// ── Create user dialog ────────────────────────────────────────────
	let createUserDialogOpen = $state(false);
	let createUserLoading = $state(false);
	let newUserDbType: 'mysql' | 'postgresql' = $state('mysql');
	let newUserSuffix = $state('');
	let newUserPassword = $state('');

	let userSuffixValid = $derived(
		/^[a-zA-Z][a-zA-Z0-9_]*$/.test(newUserSuffix) && newUserSuffix.length <= 20
	);
	let userPasswordValid = $derived(newUserPassword.length >= 8 && newUserPassword.length <= 128);
	let createUserFormValid = $derived(
		newUserSuffix.length > 0 && userSuffixValid && userPasswordValid
	);

	// ── Edit user dialog ──────────────────────────────────────────────
	let editUserDialogOpen = $state(false);
	let editUserLoading = $state(false);
	let editingUser: DatabaseUser | null = $state(null);
	let editUserPassword = $state('');

	let editUserPasswordValid = $derived(editUserPassword.length >= 8);

	// ── Delete user dialog ────────────────────────────────────────────
	let deleteUserDialogOpen = $state(false);
	let userToDelete: DatabaseUser | null = $state(null);

	// ── Wizard state ──────────────────────────────────────────────────
	let wizardStep = $state(1);
	let wizardDbType: 'mysql' | 'postgresql' = $state('mysql');
	let wizardDbName = $state('');
	let wizardUsername = $state('');
	let wizardPassword = $state('');
	let wizardPrivileges: string[] = $state(['ALL PRIVILEGES']);
	let wizardPostgis = $state(false);
	let wizardLoading = $state(false);
	let wizardComplete = $state(false);
	let wizardResult: { database: ManagedDatabase; user: DatabaseUser } | null = $state(null);

	let wizardDbNameValid = $derived(
		/^[a-zA-Z][a-zA-Z0-9_]*$/.test(wizardDbName) && wizardDbName.length <= 48
	);
	let wizardUsernameValid = $derived(
		/^[a-zA-Z][a-zA-Z0-9_]*$/.test(wizardUsername) && wizardUsername.length <= 20
	);
	let wizardPasswordValid = $derived(
		wizardPassword.length >= 8 && wizardPassword.length <= 128
	);

	// ── Data loading ──────────────────────────────────────────────────
	async function loadDatabases() {
		try {
			databases = await databasesApi.list();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load databases');
		}
	}

	async function loadDbUsers() {
		try {
			dbUsers = await databasesApi.listDbUsers();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load database users');
		}
	}

	async function loadAll() {
		loading = true;
		await Promise.all([loadDatabases(), loadDbUsers()]);
		loading = false;
	}

	onMount(() => {
		loadAll();
	});

	// Sync wizard/dialog db_type when engine filter changes
	$effect(() => {
		wizardDbType = engineFilter;
		newDbType = engineFilter;
		newUserDbType = engineFilter;
	});

	// ── Database CRUD ─────────────────────────────────────────────────
	function openCreateDbDialog() {
		newDbType = engineFilter;
		newDbName = '';
		newDbPassword = '';
		newDbPostgis = false;
		createDbDialogOpen = true;
	}

	async function handleCreateDb() {
		if (!createDbFormValid) return;
		createDbLoading = true;
		try {
			const request: CreateDatabaseRequest = {
				name: newDbName.trim(),
				password: newDbPassword,
				db_type: newDbType
			};
			if (newDbType === 'postgresql' && newDbPostgis) {
				request.postgis = true;
			}
			const created = await databasesApi.create(request);
			toast.success(`Database "${prefix}${newDbName.trim()}" created successfully`);
			if (request.postgis && !created.postgis) {
				toast.warning('PostGIS could not be switched on — try the PostGIS switch in the list');
			}
			createDbDialogOpen = false;
			await loadDatabases();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to create database');
		} finally {
			createDbLoading = false;
		}
	}

	function openEditDbDialog(db: ManagedDatabase) {
		editingDb = db;
		editDbPassword = '';
		editDbRemoteAccess = db.remote_access ?? false;
		editDbDialogOpen = true;
	}

	async function handleEditDb() {
		if (!editingDb || !editDbFormValid) return;
		editDbLoading = true;
		try {
			const request: UpdateDatabaseRequest = {};
			if (editDbPassword.length >= 8) {
				request.password = editDbPassword;
			}
			if (editDbRemoteAccess !== (editingDb.remote_access ?? false)) {
				request.remote_access = editDbRemoteAccess;
			}
			await databasesApi.update(editingDb.id, request);
			toast.success(`Database "${editingDb.name}" updated successfully`);
			editDbDialogOpen = false;
			editingDb = null;
			await loadDatabases();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update database');
		} finally {
			editDbLoading = false;
		}
	}

	function openDeleteDbDialog(db: ManagedDatabase) {
		dbToDelete = db;
		deleteDbDialogOpen = true;
	}

	async function handleDeleteDb() {
		if (!dbToDelete) return;
		try {
			await databasesApi.delete(dbToDelete.id);
			toast.success(`Database "${dbToDelete.name}" deleted successfully`);
			dbToDelete = null;
			await loadDatabases();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete database');
			throw err;
		}
	}

	// ── PostGIS ───────────────────────────────────────────────────────
	let postgisIds = $state<Set<string>>(new Set());
	/** Bumped when a change fails, so the switch shows the real state again. */
	let postgisResets = $state(0);

	async function handleSetPostgis(db: ManagedDatabase, enabled: boolean) {
		postgisIds = new Set([...postgisIds, db.id]);
		try {
			const updated = await databasesApi.setPostgis(db.id, enabled);
			databases = databases.map((d) => (d.id === updated.id ? updated : d));
			toast.success(`PostGIS ${enabled ? 'switched on' : 'switched off'} for ${db.name}`);
		} catch (err) {
			postgisResets += 1;
			toast.error(err instanceof Error ? err.message : 'Could not change PostGIS');
		} finally {
			const next = new Set(postgisIds);
			next.delete(db.id);
			postgisIds = next;
		}
	}

	async function handleRefreshSize(db: ManagedDatabase) {
		const newSet = new Set(refreshingIds);
		newSet.add(db.id);
		refreshingIds = newSet;
		try {
			const updated = await databasesApi.refreshSize(db.id);
			databases = databases.map((d) => (d.id === updated.id ? updated : d));
			toast.success(`Size refreshed for "${db.name}"`);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to refresh size');
		} finally {
			const cleared = new Set(refreshingIds);
			cleared.delete(db.id);
			refreshingIds = cleared;
		}
	}

	// ── User CRUD ─────────────────────────────────────────────────────
	function openCreateUserDialog() {
		newUserDbType = engineFilter;
		newUserSuffix = '';
		newUserPassword = '';
		createUserDialogOpen = true;
	}

	async function handleCreateUser() {
		if (!createUserFormValid) return;
		createUserLoading = true;
		try {
			const request: CreateDbUserRequest = {
				username_suffix: newUserSuffix.trim(),
				password: newUserPassword,
				db_type: newUserDbType
			};
			await databasesApi.createDbUser(request);
			toast.success(`User "${prefix}${newUserSuffix.trim()}" created successfully`);
			createUserDialogOpen = false;
			await loadDbUsers();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to create database user');
		} finally {
			createUserLoading = false;
		}
	}

	function openEditUserDialog(user: DatabaseUser) {
		editingUser = user;
		editUserPassword = '';
		editUserDialogOpen = true;
	}

	async function handleEditUser() {
		if (!editingUser || !editUserPasswordValid) return;
		editUserLoading = true;
		try {
			const request: UpdateDbUserRequest = {
				password: editUserPassword
			};
			await databasesApi.updateDbUser(editingUser.id, request);
			toast.success(`User "${editingUser.username}" updated successfully`);
			editUserDialogOpen = false;
			editingUser = null;
			await loadDbUsers();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update database user');
		} finally {
			editUserLoading = false;
		}
	}

	function openDeleteUserDialog(user: DatabaseUser) {
		userToDelete = user;
		deleteUserDialogOpen = true;
	}

	async function handleDeleteUser() {
		if (!userToDelete) return;
		try {
			await databasesApi.deleteDbUser(userToDelete.id);
			toast.success(`User "${userToDelete.username}" deleted successfully`);
			userToDelete = null;
			await loadDbUsers();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete database user');
			throw err;
		}
	}

	// Count databases a user has access to (match by username against db_user field)
	function getUserDbCount(user: DatabaseUser): number {
		return databases.filter((db) => db.db_user === user.username).length;
	}

	// ── Wizard ────────────────────────────────────────────────────────
	function resetWizard() {
		wizardStep = 1;
		wizardDbType = engineFilter;
		wizardDbName = '';
		wizardUsername = '';
		wizardPassword = '';
		wizardPrivileges = ['ALL PRIVILEGES'];
		wizardPostgis = false;
		wizardLoading = false;
		wizardComplete = false;
		wizardResult = null;
	}

	function wizardNextStep() {
		if (wizardStep === 1 && wizardDbNameValid && wizardDbName.length > 0) {
			wizardStep = 2;
		} else if (
			wizardStep === 2 &&
			wizardUsernameValid &&
			wizardUsername.length > 0 &&
			wizardPasswordValid
		) {
			wizardStep = 3;
		}
	}

	function wizardGoBack() {
		if (wizardStep > 1) {
			wizardStep -= 1;
		}
	}

	async function handleWizardComplete() {
		if (wizardPrivileges.length === 0) {
			toast.error('Please select at least one privilege');
			return;
		}
		wizardLoading = true;
		try {
			const request: DatabaseWizardRequest = {
				db_name: wizardDbName.trim(),
				username: wizardUsername.trim(),
				password: wizardPassword,
				privileges: wizardPrivileges,
				db_type: wizardDbType
			};
			if (wizardDbType === 'postgresql' && wizardPostgis) {
				request.postgis = true;
			}
			const result = await databasesApi.wizardCreate(request);
			wizardResult = { database: result.database, user: result.user };
			wizardComplete = true;
			toast.success('Database setup completed successfully');
			if (request.postgis && !result.database.postgis) {
				toast.warning('PostGIS could not be switched on — try the PostGIS switch in the list');
			}
			// Refresh data in background
			await Promise.all([loadDatabases(), loadDbUsers()]);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Wizard setup failed');
		} finally {
			wizardLoading = false;
		}
	}
</script>

<svelte:head>
	<title>{pageTitle('Databases', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<!-- Header -->
	<PageHeader title="Databases" description="Manage your databases and users.">
		{#snippet actions()}
			<Button onclick={openCreateDbDialog}>
				<Plus class="mr-2 h-4 w-4" />
				Create Database
			</Button>
		{/snippet}
	</PageHeader>

	{#if loading}
		<!-- Loading skeletons -->
		<Skeleton class="h-10 w-64" />
		<div class="grid gap-4 sm:grid-cols-3">
			{#each Array(3) as _, i (i)}
				<Skeleton class="h-24 w-full" />
			{/each}
		</div>
		<Skeleton class="h-10 w-80" />
		<Skeleton class="h-64 w-full" />
	{:else}
		<!-- Engine selector -->
		<Tabs.Root bind:value={engineFilter}>
			<Tabs.List class="w-auto">
				<Tabs.Trigger value="mysql" class="gap-2">
					<Database class="h-4 w-4" />
					MySQL
					<Badge variant="secondary" class="ml-1 h-5 px-1.5 text-xs">{mysqlDatabases}</Badge>
				</Tabs.Trigger>
				<Tabs.Trigger value="postgresql" class="gap-2">
					<Database class="h-4 w-4" />
					PostgreSQL
					<Badge variant="secondary" class="ml-1 h-5 px-1.5 text-xs">{pgDatabases}</Badge>
				</Tabs.Trigger>
			</Tabs.List>
		</Tabs.Root>

		<!-- Summary stats -->
		<div class="grid gap-4 sm:grid-cols-3">
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-primary/10 p-2">
						<Database class="h-5 w-5 text-primary" />
					</div>
					<div>
						<p class="text-2xl font-bold">{filteredTotalDatabases}</p>
						<p class="text-sm text-muted-foreground">Databases</p>
					</div>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					{#if engineFilter === 'mysql'}
						<div class="rounded-lg bg-emerald-500/10 p-2">
							<Globe class="h-5 w-5 text-emerald-500" />
						</div>
						<div>
							<p class="text-2xl font-bold">{filteredRemoteAccessCount}</p>
							<p class="text-sm text-muted-foreground">Remote Access</p>
						</div>
					{:else}
						<div class="rounded-lg bg-teal-500/10 p-2">
							<Users class="h-5 w-5 text-teal-500" />
						</div>
						<div>
							<p class="text-2xl font-bold">{filteredDbUsers.length}</p>
							<p class="text-sm text-muted-foreground">Database Users</p>
						</div>
					{/if}
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-amber-500/10 p-2">
						<HardDrive class="h-5 w-5 text-amber-500" />
					</div>
					<div>
						<p class="text-2xl font-bold">
							{filteredTotalSizeMb.toFixed(1)}
							<span class="text-sm font-normal text-muted-foreground">MB</span>
						</p>
						<p class="text-sm text-muted-foreground">Total Size</p>
					</div>
				</Card.Content>
			</Card.Root>
		</div>

		<!-- Tabs -->
		<Tabs.Root bind:value={activeTab}>
			<Tabs.List>
				<Tabs.Trigger value="databases">
					<Database class="mr-2 h-4 w-4" />
					Databases
				</Tabs.Trigger>
				<Tabs.Trigger value="users">
					<Users class="mr-2 h-4 w-4" />
					Database Users
				</Tabs.Trigger>
				<Tabs.Trigger value="wizard">
					<Wand2 class="mr-2 h-4 w-4" />
					Database Wizard
				</Tabs.Trigger>
			</Tabs.List>

			<!-- ═══════════════════════════════════════════════════════════ -->
			<!-- TAB 1: MySQL Databases                                     -->
			<!-- ═══════════════════════════════════════════════════════════ -->
			<Tabs.Content value="databases">
				{#if filteredDatabases.length === 0}
					<EmptyState
						icon={Database}
						title="No {engineFilter === 'mysql' ? 'MySQL' : 'PostgreSQL'} databases"
						description="Create your first {engineFilter === 'mysql' ? 'MySQL' : 'PostgreSQL'} database to get started."
					>
						{#snippet actions()}
							<Button onclick={openCreateDbDialog}>
								<Plus class="mr-2 h-4 w-4" />
								Create Database
							</Button>
						{/snippet}
					</EmptyState>
				{:else}
					<Card.Root>
						<Card.Header>
							<Card.Title>{engineFilter === 'mysql' ? 'MySQL' : 'PostgreSQL'} Databases</Card.Title>
							<Card.Description>
								Your {engineFilter === 'mysql' ? 'MySQL' : 'PostgreSQL'} databases and their configuration.
							</Card.Description>
						</Card.Header>
						<Card.Content>
							<div class="overflow-x-auto rounded-md border">
								<Table.Root>
									<Table.Header>
										<Table.Row>
											<Table.Head>Name</Table.Head>
											<Table.Head>User</Table.Head>
											<Table.Head>Size (MB)</Table.Head>
											{#if engineFilter === 'mysql'}
												<Table.Head>Remote Access</Table.Head>
											{:else}
												<Table.Head title="Geometry and geography types for map apps">PostGIS</Table.Head>
											{/if}
											<Table.Head>Created</Table.Head>
											<Table.Head class="w-[180px]">Actions</Table.Head>
										</Table.Row>
									</Table.Header>
									<Table.Body>
										{#each filteredDatabases as db (db.id)}
											<Table.Row>
												<Table.Cell class="font-medium">{db.name}</Table.Cell>
												<Table.Cell class="text-sm text-muted-foreground">
													{db.db_user}
												</Table.Cell>
												<Table.Cell class="text-sm text-muted-foreground">
													{db.size_mb !== null ? db.size_mb : '---'}
												</Table.Cell>
												{#if engineFilter === 'mysql'}
													<Table.Cell>
														{#if db.remote_access}
															<Badge
																variant="default"
																class="bg-emerald-500/15 text-emerald-600 hover:bg-emerald-500/20 dark:text-emerald-400"
															>
																Enabled
															</Badge>
														{:else}
															<Badge variant="secondary">Disabled</Badge>
														{/if}
													</Table.Cell>
												{:else}
													<Table.Cell>
														{#key `${db.postgis}:${postgisResets}`}
															<Switch
																checked={db.postgis ?? false}
																disabled={postgisIds.has(db.id)}
																onCheckedChange={(on) => handleSetPostgis(db, on)}
																aria-label="PostGIS for {db.name}"
																data-testid="db-postgis-{db.name}"
															/>
														{/key}
													</Table.Cell>
												{/if}
												<Table.Cell class="text-sm text-muted-foreground">
													{db.created_at ? relativeTime(db.created_at) : '---'}
												</Table.Cell>
												<Table.Cell>
													<div class="flex items-center gap-1">
														<Button
															variant="outline"
															size="sm"
															class="h-8"
															href="/databases/{db.id}"
															title="Browse tables, edit rows, run SQL, import and export"
														>
															<Table2 class="mr-1 h-3.5 w-3.5" />Open
															<span class="sr-only">{db.name}</span>
														</Button>
														<Button
															variant="ghost"
															size="icon"
															class="h-8 w-8"
															title="Edit"
															onclick={() => openEditDbDialog(db)}
														>
															<Pencil class="h-3.5 w-3.5" />
															<span class="sr-only">Edit {db.name}</span>
														</Button>
														<Button
															variant="ghost"
															size="icon"
															class="h-8 w-8"
															title="Refresh Size"
															disabled={refreshingIds.has(db.id)}
															onclick={() => handleRefreshSize(db)}
														>
															{#if refreshingIds.has(db.id)}
																<Loader2 class="h-3.5 w-3.5 animate-spin" />
															{:else}
																<RefreshCw class="h-3.5 w-3.5" />
															{/if}
															<span class="sr-only">Refresh size for {db.name}</span>
														</Button>
														<Button
															variant="ghost"
															size="icon"
															class="h-8 w-8 text-destructive hover:text-destructive"
															title="Delete"
															onclick={() => openDeleteDbDialog(db)}
														>
															<Trash2 class="h-3.5 w-3.5" />
															<span class="sr-only">Delete {db.name}</span>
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
			</Tabs.Content>

			<!-- ═══════════════════════════════════════════════════════════ -->
			<!-- TAB 2: MySQL Users                                         -->
			<!-- ═══════════════════════════════════════════════════════════ -->
			<Tabs.Content value="users">
				{#if filteredDbUsers.length === 0}
					<EmptyState
						icon={Users}
						title="No {engineFilter === 'mysql' ? 'MySQL' : 'PostgreSQL'} database users"
						description="Create a standalone {engineFilter === 'mysql' ? 'MySQL' : 'PostgreSQL'} database user to manage database access separately."
					>
						{#snippet actions()}
							<Button onclick={openCreateUserDialog}>
								<Plus class="mr-2 h-4 w-4" />
								Create User
							</Button>
						{/snippet}
					</EmptyState>
				{:else}
					<Card.Root>
						<Card.Header class="flex flex-row items-center justify-between">
							<div>
								<Card.Title>{engineFilter === 'mysql' ? 'MySQL' : 'PostgreSQL'} Database Users</Card.Title>
								<Card.Description>
									Standalone {engineFilter === 'mysql' ? 'MySQL' : 'PostgreSQL'} database users and their access.
								</Card.Description>
							</div>
							<Button onclick={openCreateUserDialog}>
								<Plus class="mr-2 h-4 w-4" />
								Create User
							</Button>
						</Card.Header>
						<Card.Content>
							<div class="overflow-x-auto rounded-md border">
								<Table.Root>
									<Table.Header>
										<Table.Row>
											<Table.Head>Username</Table.Head>
											<Table.Head>Databases</Table.Head>
											<Table.Head>Max Connections</Table.Head>
											<Table.Head>Created</Table.Head>
											<Table.Head class="w-[140px]">Actions</Table.Head>
										</Table.Row>
									</Table.Header>
									<Table.Body>
										{#each filteredDbUsers as user (user.id)}
											<Table.Row>
												<Table.Cell class="font-medium">{user.username}</Table.Cell>
												<Table.Cell>
													<Badge variant="secondary">
														{getUserDbCount(user)}
													</Badge>
												</Table.Cell>
												<Table.Cell class="text-sm text-muted-foreground">
													{user.max_connections ?? 'Unlimited'}
												</Table.Cell>
												<Table.Cell class="text-sm text-muted-foreground">
													{user.created_at ? relativeTime(user.created_at) : '---'}
												</Table.Cell>
												<Table.Cell>
													<div class="flex items-center gap-1">
														<Button
															variant="ghost"
															size="icon"
															class="h-8 w-8"
															title="Edit"
															onclick={() => openEditUserDialog(user)}
														>
															<Pencil class="h-3.5 w-3.5" />
															<span class="sr-only">Edit {user.username}</span>
														</Button>
														<Button
															variant="ghost"
															size="icon"
															class="h-8 w-8 text-destructive hover:text-destructive"
															title="Delete"
															onclick={() => openDeleteUserDialog(user)}
														>
															<Trash2 class="h-3.5 w-3.5" />
															<span class="sr-only">Delete {user.username}</span>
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
			</Tabs.Content>

			<!-- ═══════════════════════════════════════════════════════════ -->
			<!-- TAB 3: Database Wizard                                     -->
			<!-- ═══════════════════════════════════════════════════════════ -->
			<Tabs.Content value="wizard">
				<Card.Root>
					<Card.Header>
						<Card.Title class="flex items-center gap-2">
							<Wand2 class="h-5 w-5" />
							Database Setup Wizard
						</Card.Title>
						<Card.Description>
							Create a database, user, and assign privileges in one go.
						</Card.Description>
					</Card.Header>
					<Card.Content>
						{#if wizardComplete && wizardResult}
							<!-- Wizard complete summary -->
							<div class="space-y-6">
								<div class="rounded-lg border border-emerald-200 bg-emerald-50 p-6 dark:border-emerald-800 dark:bg-emerald-950/30">
									<div class="flex items-center gap-3 mb-4">
										<div class="rounded-full bg-emerald-500 p-1.5">
											<Check class="h-5 w-5 text-white" />
										</div>
										<h3 class="text-lg font-semibold text-emerald-700 dark:text-emerald-300">
											Setup Complete
										</h3>
									</div>
									<div class="grid gap-3 sm:grid-cols-2">
										<div class="space-y-1">
											<p class="text-sm font-medium text-muted-foreground">Database</p>
											<p class="font-mono text-sm">{wizardResult.database.name}</p>
										</div>
										<div class="space-y-1">
											<p class="text-sm font-medium text-muted-foreground">User</p>
											<p class="font-mono text-sm">{wizardResult.user.username}</p>
										</div>
										<div class="space-y-1">
											<p class="text-sm font-medium text-muted-foreground">Privileges</p>
											<p class="text-sm">{wizardPrivileges.join(', ')}</p>
										</div>
										<div class="space-y-1">
											<p class="text-sm font-medium text-muted-foreground">Host</p>
											<p class="font-mono text-sm">{wizardResult.database.db_type === 'postgresql' ? '127.0.0.1:5433' : 'localhost'}</p>
											{#if wizardResult.database.db_type === 'postgresql'}
												<p class="text-xs text-muted-foreground">From a Docker app: <span class="font-mono">172.17.0.1:5433</span></p>
											{/if}
										</div>
										{#if wizardResult.database.db_type === 'postgresql'}
											<div class="space-y-1">
												<p class="text-sm font-medium text-muted-foreground">PostGIS</p>
												<p class="text-sm">{wizardResult.database.postgis ? 'On' : 'Off'}</p>
											</div>
										{/if}
									</div>
								</div>
								<Button variant="outline" onclick={resetWizard}>
									<RefreshCw class="mr-2 h-4 w-4" />
									Start Over
								</Button>
							</div>
						{:else}
							<!-- Step indicators -->
							<div class="mb-8">
								<div class="flex items-center gap-2">
									<!-- Step 1 indicator -->
									<div class="flex items-center gap-2">
										<div
											class="flex h-8 w-8 items-center justify-center rounded-full text-sm font-medium {wizardStep > 1
												? 'bg-emerald-500 text-white'
												: wizardStep === 1
													? 'bg-primary text-primary-foreground'
													: 'bg-muted text-muted-foreground'}"
										>
											{#if wizardStep > 1}
												<Check class="h-4 w-4" />
											{:else}
												1
											{/if}
										</div>
										<span
											class="text-sm font-medium {wizardStep >= 1 ? 'text-foreground' : 'text-muted-foreground'}"
										>
											Database
										</span>
									</div>
									<ChevronRight class="h-4 w-4 text-muted-foreground" />
									<!-- Step 2 indicator -->
									<div class="flex items-center gap-2">
										<div
											class="flex h-8 w-8 items-center justify-center rounded-full text-sm font-medium {wizardStep > 2
												? 'bg-emerald-500 text-white'
												: wizardStep === 2
													? 'bg-primary text-primary-foreground'
													: 'bg-muted text-muted-foreground'}"
										>
											{#if wizardStep > 2}
												<Check class="h-4 w-4" />
											{:else}
												2
											{/if}
										</div>
										<span
											class="text-sm font-medium {wizardStep >= 2 ? 'text-foreground' : 'text-muted-foreground'}"
										>
											User
										</span>
									</div>
									<ChevronRight class="h-4 w-4 text-muted-foreground" />
									<!-- Step 3 indicator -->
									<div class="flex items-center gap-2">
										<div
											class="flex h-8 w-8 items-center justify-center rounded-full text-sm font-medium {wizardStep === 3
												? 'bg-primary text-primary-foreground'
												: 'bg-muted text-muted-foreground'}"
										>
											3
										</div>
										<span
											class="text-sm font-medium {wizardStep >= 3 ? 'text-foreground' : 'text-muted-foreground'}"
										>
											Privileges
										</span>
									</div>
								</div>
							</div>

							<!-- Step 1: Create Database -->
							{#if wizardStep === 1}
								<div class="max-w-lg space-y-4">
									<div class="grid gap-2">
										<Label for="wizard-db-name">Database Name</Label>
										<PrefixedInput
											id="wizard-db-name"
											{prefix}
											placeholder="my_database"
											bind:value={wizardDbName}
											disabled={wizardLoading}
										/>
										{#if wizardDbName.length > 0 && !wizardDbNameValid}
											<p class="text-xs text-destructive">
												Must start with a letter, contain only letters/digits/underscores, max 48 chars.
											</p>
										{/if}
									</div>
									{#if wizardDbType === 'postgresql'}
										<div class="flex items-start justify-between gap-4 rounded-md border p-3">
											<div class="space-y-0.5">
												<Label for="wizard-db-postgis">PostGIS (maps)</Label>
												<p class="text-xs text-muted-foreground">
													Adds geometry and geography types for map apps. Leave off if you are not sure.
												</p>
											</div>
											<Switch id="wizard-db-postgis" bind:checked={wizardPostgis} disabled={wizardLoading} />
										</div>
									{/if}
									<div class="flex gap-2">
										<Button
											onclick={wizardNextStep}
											disabled={wizardDbName.length === 0 || !wizardDbNameValid}
										>
											Next Step
											<ChevronRight class="ml-2 h-4 w-4" />
										</Button>
									</div>
								</div>
							{/if}

							<!-- Step 1 summary (when past step 1) -->
							{#if wizardStep > 1}
								<div class="mb-6 flex items-center gap-3 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 dark:border-emerald-800 dark:bg-emerald-950/30">
									<Check class="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
									<span class="text-sm">
										Database:
										<span class="font-mono font-medium">{prefix}{wizardDbName}</span>
									</span>
								</div>
							{/if}

							<!-- Step 2: Create User -->
							{#if wizardStep === 2}
								<div class="max-w-lg space-y-4">
									<div class="grid gap-2">
										<Label for="wizard-username">Username</Label>
										<PrefixedInput
											id="wizard-username"
											{prefix}
											placeholder="db_user"
											bind:value={wizardUsername}
											disabled={wizardLoading}
										/>
										{#if wizardUsername.length > 0 && !wizardUsernameValid}
											<p class="text-xs text-destructive">
												Must start with a letter, contain only letters/digits/underscores, max 20 chars.
											</p>
										{/if}
									</div>
									<div class="grid gap-2">
										<Label for="wizard-password">Password</Label>
										<PasswordInput
											id="wizard-password"
											placeholder="Minimum 8 characters"
											bind:value={wizardPassword}
											disabled={wizardLoading}
										/>
										{#if wizardPassword.length > 0 && !wizardPasswordValid}
											<p class="text-xs text-destructive">
												Password must be between 8 and 128 characters.
											</p>
										{/if}
									</div>
									<div class="flex gap-2">
										<Button variant="outline" onclick={wizardGoBack}>
											Go Back
										</Button>
										<Button
											onclick={wizardNextStep}
											disabled={wizardUsername.length === 0 ||
												!wizardUsernameValid ||
												!wizardPasswordValid}
										>
											Next Step
											<ChevronRight class="ml-2 h-4 w-4" />
										</Button>
									</div>
								</div>
							{/if}

							<!-- Step 2 summary (when past step 2) -->
							{#if wizardStep > 2}
								<div class="mb-6 flex items-center gap-3 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 dark:border-emerald-800 dark:bg-emerald-950/30">
									<Check class="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
									<span class="text-sm">
										User:
										<span class="font-mono font-medium">{prefix}{wizardUsername}</span>
									</span>
								</div>
							{/if}

							<!-- Step 3: Assign Privileges -->
							{#if wizardStep === 3}
								<div class="space-y-4">
									<div class="grid gap-2">
										<Label>Privileges</Label>
										<PrivilegeSelector bind:selected={wizardPrivileges} dbType={wizardDbType} />
									</div>
									<div class="flex gap-2">
										<Button variant="outline" onclick={wizardGoBack}>
											Go Back
										</Button>
										<Button
											onclick={handleWizardComplete}
											disabled={wizardLoading || wizardPrivileges.length === 0}
										>
											{#if wizardLoading}
												<Loader2 class="mr-2 h-4 w-4 animate-spin" />
												Creating...
											{:else}
												<Wand2 class="mr-2 h-4 w-4" />
												Complete Setup
											{/if}
										</Button>
									</div>
								</div>
							{/if}
						{/if}
					</Card.Content>
				</Card.Root>
			</Tabs.Content>
		</Tabs.Root>
	{/if}
</div>

<!-- ═══════════════════════════════════════════════════════════════════ -->
<!-- DIALOGS                                                           -->
<!-- ═══════════════════════════════════════════════════════════════════ -->

<!-- Create Database Dialog -->
<Dialog.Root bind:open={createDbDialogOpen}>
	<Dialog.Content class="sm:max-w-[425px]">
		<Dialog.Header>
			<Dialog.Title>Create Database</Dialog.Title>
			<Dialog.Description>
				Create a new database with a dedicated user.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="create-db-name">Database Name</Label>
				<PrefixedInput
					id="create-db-name"
					{prefix}
					placeholder="my_database"
					bind:value={newDbName}
					disabled={createDbLoading}
				/>
				{#if newDbName.length > 0 && !dbNameValid}
					<p class="text-xs text-destructive">
						Must start with a letter, contain only letters/digits/underscores, max 48 chars.
					</p>
				{/if}
			</div>
			<div class="grid gap-2">
				<Label for="create-db-password">Password</Label>
				<PasswordInput
					id="create-db-password"
					placeholder="Minimum 8 characters"
					bind:value={newDbPassword}
					disabled={createDbLoading}
				/>
				{#if newDbPassword.length > 0 && !dbPasswordValid}
					<p class="text-xs text-destructive">
						Password must be at least 8 characters.
					</p>
				{/if}
			</div>
			{#if newDbType === 'postgresql'}
				<div class="flex items-start justify-between gap-4 rounded-md border p-3">
					<div class="space-y-0.5">
						<Label for="create-db-postgis">PostGIS (maps)</Label>
						<p class="text-xs text-muted-foreground">
							Adds geometry and geography types for map apps. Leave off if you are not sure.
						</p>
					</div>
					<Switch id="create-db-postgis" bind:checked={newDbPostgis} disabled={createDbLoading} />
				</div>
			{/if}
		</div>
		<Dialog.Footer>
			<Button
				variant="outline"
				onclick={() => (createDbDialogOpen = false)}
				disabled={createDbLoading}
			>
				Cancel
			</Button>
			<Button onclick={handleCreateDb} disabled={createDbLoading || !createDbFormValid}>
				{#if createDbLoading}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
					Creating...
				{:else}
					Create Database
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Edit Database Dialog -->
<Dialog.Root bind:open={editDbDialogOpen}>
	<Dialog.Content class="sm:max-w-[425px]">
		<Dialog.Header>
			<Dialog.Title>Edit Database</Dialog.Title>
			<Dialog.Description>
				Update the password or remote access settings for
				<span class="font-medium">{editingDb?.name ?? ''}</span>.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="edit-db-password">New Password</Label>
				<PasswordInput
					id="edit-db-password"
					placeholder="Leave blank to keep current"
					bind:value={editDbPassword}
					disabled={editDbLoading}
				/>
				{#if editDbPassword.length > 0 && !editDbPasswordValid}
					<p class="text-xs text-destructive">
						Password must be at least 8 characters.
					</p>
				{/if}
			</div>
			{#if editingDb?.db_type === 'mysql'}
				<div class="flex items-center justify-between gap-4">
					<div class="space-y-0.5">
						<Label for="edit-db-remote-access">Remote Access</Label>
						<p class="text-xs text-muted-foreground">
							Allow connections from external hosts.
						</p>
					</div>
					<Switch
						id="edit-db-remote-access"
						bind:checked={editDbRemoteAccess}
						disabled={editDbLoading}
					/>
				</div>
				{#if editDbRemoteAccess && !(editingDb?.remote_access ?? false) && editDbPassword.length === 0}
					<p class="text-xs text-amber-600 dark:text-amber-400">
						A new password is required when enabling remote access.
					</p>
				{/if}
			{/if}
		</div>
		<Dialog.Footer>
			<Button
				variant="outline"
				onclick={() => (editDbDialogOpen = false)}
				disabled={editDbLoading}
			>
				Cancel
			</Button>
			<Button onclick={handleEditDb} disabled={editDbLoading || !editDbFormValid}>
				{#if editDbLoading}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
					Saving...
				{:else}
					Save Changes
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Delete Database Confirmation Dialog -->
<ConfirmDialog
	bind:open={deleteDbDialogOpen}
	title="Delete Database"
	description="Are you sure you want to delete the database &quot;{dbToDelete?.name ?? ''}&quot;? This will permanently remove the database, all its data, and the associated user. This action cannot be undone."
	confirmLabel="Delete"
	onConfirm={handleDeleteDb}
/>

<!-- Create User Dialog -->
<Dialog.Root bind:open={createUserDialogOpen}>
	<Dialog.Content class="sm:max-w-[425px]">
		<Dialog.Header>
			<Dialog.Title>Create Database User</Dialog.Title>
			<Dialog.Description>
				Create a new standalone database user.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="create-user-suffix">Username</Label>
				<PrefixedInput
					id="create-user-suffix"
					{prefix}
					placeholder="db_user"
					bind:value={newUserSuffix}
					disabled={createUserLoading}
				/>
				{#if newUserSuffix.length > 0 && !userSuffixValid}
					<p class="text-xs text-destructive">
						Must start with a letter, contain only letters/digits/underscores, max 20 chars.
					</p>
				{/if}
			</div>
			<div class="grid gap-2">
				<Label for="create-user-password">Password</Label>
				<PasswordInput
					id="create-user-password"
					placeholder="Minimum 8 characters"
					bind:value={newUserPassword}
					disabled={createUserLoading}
				/>
				{#if newUserPassword.length > 0 && !userPasswordValid}
					<p class="text-xs text-destructive">
						Password must be at least 8 characters.
					</p>
				{/if}
			</div>
		</div>
		<Dialog.Footer>
			<Button
				variant="outline"
				onclick={() => (createUserDialogOpen = false)}
				disabled={createUserLoading}
			>
				Cancel
			</Button>
			<Button onclick={handleCreateUser} disabled={createUserLoading || !createUserFormValid}>
				{#if createUserLoading}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
					Creating...
				{:else}
					Create User
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Edit User Dialog -->
<Dialog.Root bind:open={editUserDialogOpen}>
	<Dialog.Content class="sm:max-w-[425px]">
		<Dialog.Header>
			<Dialog.Title>Edit Database User</Dialog.Title>
			<Dialog.Description>
				Change the password for
				<span class="font-medium">{editingUser?.username ?? ''}</span>.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="edit-user-password">New Password</Label>
				<PasswordInput
					id="edit-user-password"
					placeholder="Minimum 8 characters"
					bind:value={editUserPassword}
					disabled={editUserLoading}
				/>
				{#if editUserPassword.length > 0 && !editUserPasswordValid}
					<p class="text-xs text-destructive">
						Password must be at least 8 characters.
					</p>
				{/if}
			</div>
		</div>
		<Dialog.Footer>
			<Button
				variant="outline"
				onclick={() => (editUserDialogOpen = false)}
				disabled={editUserLoading}
			>
				Cancel
			</Button>
			<Button
				onclick={handleEditUser}
				disabled={editUserLoading || !editUserPasswordValid || editUserPassword.length === 0}
			>
				{#if editUserLoading}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
					Saving...
				{:else}
					Save Changes
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Delete User Confirmation Dialog -->
<ConfirmDialog
	bind:open={deleteUserDialogOpen}
	title="Delete Database User"
	description="Are you sure you want to delete the user &quot;{userToDelete?.username ?? ''}&quot;? A MySQL user's privileges go with it; a PostgreSQL user must have its database access revoked first. This action cannot be undone."
	confirmLabel="Delete"
	onConfirm={handleDeleteUser}
/>
