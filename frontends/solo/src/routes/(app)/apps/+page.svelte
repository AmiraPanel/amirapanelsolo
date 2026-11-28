<script lang="ts">
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { onMount, untrack } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		Rocket,
		Globe,
		Play,
		Square,
		RotateCw,
		Trash2,
		FileText,
		Loader2,
		Plus
	} from '@lucide/svelte';
	import { domainsApi } from '$lib/api/domains';
	import { appsApi } from '$lib/api/apps';
	import type { Domain, App, CreateAppRequest } from '$lib/types';
	import { relativeTime } from '$lib/utils/format';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Select from '$lib/components/ui/select';

	// ── State ──────────────────────────────────────────────────────────
	let domains: Domain[] = $state([]);
	let apps: App[] = $state([]);
	let loadingDomains = $state(true);
	let loadingApps = $state(false);

	let selectedDomainId: string = $state('');

	// Create dialog
	let createDialogOpen = $state(false);
	let createLoading = $state(false);
	let appName = $state('');
	let appType: string = $state('nodejs');
	let entryPoint = $state('');
	let runtimeVersion = $state('');
	let appArgs = $state('');
	let startupMode: string = $state('auto');

	// Delete dialog
	let deleteDialogOpen = $state(false);
	let appToDelete: App | null = $state(null);

	// Logs dialog
	let logsDialogOpen = $state(false);
	let logsApp: App | null = $state(null);
	let logsContent = $state('');
	let logsLoading = $state(false);

	// Action tracking (start/stop/restart per app)
	let actionIds = $state<Set<string>>(new Set());

	// ── Derived ────────────────────────────────────────────────────────
	let selectedDomain = $derived(domains.find((d) => d.id === selectedDomainId) ?? null);

	let createFormValid = $derived(appName.trim().length > 0 && appType.length > 0);

	let entryPointPlaceholder = $derived(
		appType === 'python' ? 'app:application' : appType === 'binary' ? 'app' : 'index.js'
	);
	let runtimeVersionPlaceholder = $derived(appType === 'python' ? '3.12' : '22');

	// ── Data loading ───────────────────────────────────────────────────
	async function loadDomains() {
		loadingDomains = true;
		try {
			domains = await domainsApi.listMine();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load domains');
		} finally {
			loadingDomains = false;
		}
	}

	async function loadApps() {
		if (!selectedDomainId) {
			apps = [];
			return;
		}
		loadingApps = true;
		try {
			apps = await appsApi.listByDomain(selectedDomainId);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load applications');
		} finally {
			loadingApps = false;
		}
	}

	onMount(() => {
		loadDomains();
	});

	// Reload apps when domain selection changes
	$effect(() => {
		if (selectedDomainId) {
			untrack(() => loadApps());
		} else {
			apps = [];
		}
	});

	// ── Create App ────────────────────────────────────────────────────
	function resetCreateForm() {
		appName = '';
		appType = 'nodejs';
		entryPoint = '';
		runtimeVersion = '';
		appArgs = '';
		startupMode = 'auto';
	}

	function openCreateDialog() {
		resetCreateForm();
		createDialogOpen = true;
	}

	async function handleCreate() {
		if (!createFormValid || !selectedDomainId) return;

		createLoading = true;
		try {
			const request: CreateAppRequest = {
				name: appName.trim(),
				app_type: appType
			};
			if (entryPoint.trim()) {
				request.entry_point = entryPoint.trim();
			}
			if (runtimeVersion.trim()) {
				request.runtime_version = runtimeVersion.trim();
			}
			if (startupMode) {
				request.startup_mode = startupMode;
			}
			if (appType === 'binary' && appArgs.trim()) {
				request.args = appArgs.trim();
			}
			await appsApi.create(selectedDomainId, request);
			toast.success('Application created successfully');
			createDialogOpen = false;
			await loadApps();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to create application');
		} finally {
			createLoading = false;
		}
	}

	// ── App Actions (Start/Stop/Restart) ──────────────────────────────
	function addActionId(id: string) {
		const newSet = new Set(actionIds);
		newSet.add(id);
		actionIds = newSet;
	}

	function removeActionId(id: string) {
		const cleared = new Set(actionIds);
		cleared.delete(id);
		actionIds = cleared;
	}

	async function handleStart(app: App) {
		addActionId(app.id);
		try {
			await appsApi.start(selectedDomainId, app.id);
			toast.success(`Application "${app.name}" started`);
			await loadApps();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to start application');
		} finally {
			removeActionId(app.id);
		}
	}

	async function handleStop(app: App) {
		addActionId(app.id);
		try {
			await appsApi.stop(selectedDomainId, app.id);
			toast.success(`Application "${app.name}" stopped`);
			await loadApps();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to stop application');
		} finally {
			removeActionId(app.id);
		}
	}

	async function handleRestart(app: App) {
		addActionId(app.id);
		try {
			await appsApi.restart(selectedDomainId, app.id);
			toast.success(`Application "${app.name}" restarted`);
			await loadApps();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to restart application');
		} finally {
			removeActionId(app.id);
		}
	}

	// ── Delete App ────────────────────────────────────────────────────
	function openDeleteDialog(app: App) {
		appToDelete = app;
		deleteDialogOpen = true;
	}

	async function handleDelete() {
		if (!appToDelete || !selectedDomainId) return;

		try {
			await appsApi.delete(selectedDomainId, appToDelete.id);
			toast.success(`Application "${appToDelete.name}" deleted`);
			appToDelete = null;
			// Don't let reload failure bubble up to ConfirmDialog
			loadApps().catch(() => {
				toast.error('Failed to refresh applications');
			});
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete application');
			throw err;
		}
	}

	// ── Logs Viewer ───────────────────────────────────────────────────
	async function openLogsDialog(app: App) {
		logsApp = app;
		logsContent = '';
		logsLoading = true;
		logsDialogOpen = true;

		try {
			const result = await appsApi.getLogs(selectedDomainId, app.id, 200);
			logsContent = result.logs;
		} catch (err) {
			logsContent = err instanceof Error ? err.message : 'Failed to load logs';
		} finally {
			logsLoading = false;
		}
	}

	// ── Helpers ───────────────────────────────────────────────────────
	function appTypeLabel(type: string): string {
		switch (type) {
			case 'nodejs':
				return 'Node.js';
			case 'python':
				return 'Python';
			case 'binary':
				return 'Binary';
			default:
				return type;
		}
	}
</script>

<svelte:head>
	<title>{pageTitle('Apps', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<!-- Header -->
	<PageHeader title="Apps" description="Deploy and manage Node.js, Python, and Binary applications." />

	{#if loadingDomains}
		<!-- Loading skeletons -->
		<div class="space-y-4">
			<Skeleton class="h-10 w-full max-w-xs" />
			<Skeleton class="h-64 w-full" />
		</div>
	{:else}
		<!-- Domain selector -->
		<div class="flex items-center gap-3">
			<Globe class="h-4 w-4 text-muted-foreground" />
			<Select.Root
				type="single"
				value={selectedDomainId}
				onValueChange={(v) => {
					if (v) selectedDomainId = v;
				}}
			>
				<Select.Trigger class="w-[300px]">
					<span>{selectedDomain ? selectedDomain.domain : 'Select a domain...'}</span>
				</Select.Trigger>
				<Select.Content>
					{#each domains as domain (domain.id)}
						<Select.Item value={domain.id}>{domain.domain}</Select.Item>
					{/each}
				</Select.Content>
			</Select.Root>
		</div>

		{#if !selectedDomainId}
			<!-- No domain selected -->
			<EmptyState
				icon={Rocket}
				title="Select a domain"
				description="Choose a domain to manage applications."
			/>
		{:else if loadingApps}
			<!-- Loading apps -->
			<div class="space-y-4">
				<Skeleton class="h-12 w-full" />
				<Skeleton class="h-12 w-full" />
				<Skeleton class="h-12 w-full" />
			</div>
		{:else if apps.length === 0}
			<!-- No apps for this domain -->
			<EmptyState
				icon={Rocket}
				title="No applications"
				description="Create a Node.js, Python, or Binary application to get started."
			>
				{#snippet actions()}
					<Button onclick={openCreateDialog}>
						<Plus class="mr-2 h-4 w-4" />
						Create App
					</Button>
				{/snippet}
			</EmptyState>
		{:else}
			<!-- Apps table -->
			<Card.Root>
				<Card.Header>
					<Card.Title>Applications</Card.Title>
					<Card.Description>
						Applications deployed on {selectedDomain?.domain ?? ''}.
					</Card.Description>
				</Card.Header>
				<Card.Content>
					<div class="rounded-md border overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Name</Table.Head>
									<Table.Head>Type</Table.Head>
									<Table.Head>Entry Point</Table.Head>
									<Table.Head>Port</Table.Head>
									<Table.Head>Status</Table.Head>
									<Table.Head>Created</Table.Head>
									<Table.Head class="w-[180px]">Actions</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each apps as app (app.id)}
									<Table.Row>
										<Table.Cell class="font-medium">
											<a
												href="/apps/{app.id}"
												class="hover:underline text-primary"
											>
												{app.name}
											</a>
										</Table.Cell>
										<Table.Cell>
											{#if app.app_type === 'nodejs'}
												<Badge
													variant="default"
													class="bg-emerald-500/15 text-emerald-600 hover:bg-emerald-500/20 dark:text-emerald-400"
												>
													Node.js
												</Badge>
											{:else if app.app_type === 'python'}
												<Badge
													variant="default"
													class="bg-sky-500/15 text-sky-600 hover:bg-sky-500/20 dark:text-sky-400"
												>
													Python
												</Badge>
											{:else if app.app_type === 'binary'}
												<Badge
													variant="default"
													class="bg-orange-500/15 text-orange-600 hover:bg-orange-500/20 dark:text-orange-400"
												>
													Binary
												</Badge>
											{:else}
												<Badge variant="secondary">
													{app.app_type}
												</Badge>
											{/if}
										</Table.Cell>
										<Table.Cell class="font-mono text-sm text-muted-foreground">
											{app.entry_point ?? '---'}
										</Table.Cell>
										<Table.Cell class="font-mono text-sm text-muted-foreground">
											{app.port ?? '---'}
										</Table.Cell>
										<Table.Cell>
											{#if app.status === 'running'}
												<Badge
													variant="default"
													class="bg-emerald-500/15 text-emerald-600 hover:bg-emerald-500/20 dark:text-emerald-400"
												>
													Running
												</Badge>
											{:else if app.status === 'error'}
												<Badge variant="destructive">
													Error
												</Badge>
											{:else}
												<Badge variant="secondary">
													{app.status ?? 'Stopped'}
												</Badge>
											{/if}
										</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground">
											{app.created_at ? relativeTime(app.created_at) : '---'}
										</Table.Cell>
										<Table.Cell>
											<div class="flex items-center gap-1">
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													title="Start"
													disabled={actionIds.has(app.id)}
													onclick={() => handleStart(app)}
												>
													{#if actionIds.has(app.id)}
														<Loader2 class="h-3.5 w-3.5 animate-spin" />
													{:else}
														<Play class="h-3.5 w-3.5" />
													{/if}
													<span class="sr-only">Start {app.name}</span>
												</Button>
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													title="Stop"
													disabled={actionIds.has(app.id)}
													onclick={() => handleStop(app)}
												>
													{#if actionIds.has(app.id)}
														<Loader2 class="h-3.5 w-3.5 animate-spin" />
													{:else}
														<Square class="h-3.5 w-3.5" />
													{/if}
													<span class="sr-only">Stop {app.name}</span>
												</Button>
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													title="Restart"
													disabled={actionIds.has(app.id)}
													onclick={() => handleRestart(app)}
												>
													{#if actionIds.has(app.id)}
														<Loader2 class="h-3.5 w-3.5 animate-spin" />
													{:else}
														<RotateCw class="h-3.5 w-3.5" />
													{/if}
													<span class="sr-only">Restart {app.name}</span>
												</Button>
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													title="View Logs"
													onclick={() => openLogsDialog(app)}
												>
													<FileText class="h-3.5 w-3.5" />
													<span class="sr-only">Logs for {app.name}</span>
												</Button>
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8 text-destructive hover:text-destructive"
													title="Delete"
													onclick={() => openDeleteDialog(app)}
												>
													<Trash2 class="h-3.5 w-3.5" />
													<span class="sr-only">Delete {app.name}</span>
												</Button>
											</div>
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
					<div class="mt-4">
						<Button onclick={openCreateDialog}>
							<Plus class="mr-2 h-4 w-4" />
							Create App
						</Button>
					</div>
				</Card.Content>
			</Card.Root>
		{/if}
	{/if}
</div>

<!-- Create App Dialog -->
<Dialog.Root bind:open={createDialogOpen}>
	<Dialog.Content class="sm:max-w-[475px]">
		<Dialog.Header>
			<Dialog.Title>Create Application</Dialog.Title>
			<Dialog.Description>
				Deploy a new application on {selectedDomain?.domain ?? ''}.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="app-name">App Name</Label>
				<Input
					id="app-name"
					placeholder="my-app"
					bind:value={appName}
					disabled={createLoading}
				/>
			</div>
			<div class="grid gap-2">
				<Label for="app-type">App Type</Label>
				<Select.Root
					type="single"
					value={appType}
					onValueChange={(v) => {
						if (v) appType = v;
					}}
				>
					<Select.Trigger id="app-type" class="w-full" disabled={createLoading}>
						<span>{appTypeLabel(appType)}</span>
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="nodejs">Node.js</Select.Item>
						<Select.Item value="python">Python</Select.Item>
						<Select.Item value="binary">Binary (Rust, Go, etc.)</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>
			<div class="grid gap-2">
				<Label for="app-entry">Entry Point</Label>
				<Input
					id="app-entry"
					placeholder={entryPointPlaceholder}
					bind:value={entryPoint}
					disabled={createLoading}
				/>
				<p class="text-xs text-muted-foreground">
					{#if appType === 'python'}
						WSGI/ASGI entry point (e.g., app:application, main:app)
					{:else if appType === 'binary'}
						Binary filename (e.g., app, server, myservice)
					{:else}
						Path to main file (e.g., index.js, server.js, app.js)
					{/if}
				</p>
			</div>
			{#if appType === 'binary'}
				<div class="grid gap-2">
					<Label for="app-args">Command Arguments</Label>
					<Input
						id="app-args"
						placeholder="--host 0.0.0.0 --workers 4"
						bind:value={appArgs}
						disabled={createLoading}
					/>
					<p class="text-xs text-muted-foreground">
						Optional arguments passed to the binary on startup.
					</p>
				</div>
			{/if}
			<div class="grid grid-cols-2 gap-4">
				{#if appType !== 'binary'}
				<div class="grid gap-2">
					<Label for="app-runtime">Runtime Version</Label>
					<Input
						id="app-runtime"
						placeholder={runtimeVersionPlaceholder}
						bind:value={runtimeVersion}
						disabled={createLoading}
					/>
				</div>
				{/if}
				<div class="grid gap-2">
					<Label for="app-startup">Startup Mode</Label>
					<Select.Root
						type="single"
						value={startupMode}
						onValueChange={(v) => {
							if (v) startupMode = v;
						}}
					>
						<Select.Trigger id="app-startup" class="w-full" disabled={createLoading}>
							<span>{startupMode === 'auto' ? 'Auto' : 'Manual'}</span>
						</Select.Trigger>
						<Select.Content>
							<Select.Item value="auto">Auto</Select.Item>
							<Select.Item value="manual">Manual</Select.Item>
						</Select.Content>
					</Select.Root>
					<p class="text-xs text-muted-foreground">
						Auto: starts again after a server reboot. Manual: stays stopped until you start it.
					</p>
				</div>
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
					Create
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Logs Viewer Dialog -->
<Dialog.Root bind:open={logsDialogOpen}>
	<Dialog.Content class="sm:max-w-[700px]">
		<Dialog.Header>
			<Dialog.Title>Application Logs</Dialog.Title>
			<Dialog.Description>
				{#if logsApp}
					Logs for "{logsApp.name}" (last 200 lines)
				{/if}
			</Dialog.Description>
		</Dialog.Header>
		<div class="py-4">
			{#if logsLoading}
				<div class="flex items-center justify-center py-12">
					<Loader2 class="h-6 w-6 animate-spin text-muted-foreground" />
				</div>
			{:else}
				<div class="max-h-[400px] overflow-auto rounded-md border bg-muted/50 p-4">
					<pre class="whitespace-pre-wrap font-mono text-xs leading-relaxed text-muted-foreground">{logsContent || 'No logs available.'}</pre>
				</div>
			{/if}
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (logsDialogOpen = false)}>
				Close
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Delete Confirmation Dialog -->
<ConfirmDialog
	bind:open={deleteDialogOpen}
	title="Delete Application"
	description="Are you sure you want to delete &quot;{appToDelete?.name ?? ''}&quot;? This will stop the application process and remove its configuration. This action cannot be undone."
	confirmLabel="Delete"
	onConfirm={handleDelete}
/>
