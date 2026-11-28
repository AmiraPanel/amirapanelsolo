<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { toast } from 'svelte-sonner';
	import {
		ArrowLeft,
		Rocket,
		GitBranch,
		History,
		Play,
		Square,
		RotateCw,
		Loader2,
		Copy,
		Check,
		Trash2,
		ExternalLink,
		Webhook,
		Settings,
		Terminal,
		ChevronDown
	} from '@lucide/svelte';
	import { appsApi } from '$lib/api/apps';
	import { domainsApi } from '$lib/api/domains';
	import type {
		App,
		Domain,
		DeployEvent,
		SetupGitDeployRequest,
		WebhookInfo
	} from '$lib/types';
	import { relativeTime } from '$lib/utils/format';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import { Switch } from '$lib/components/ui/switch';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Separator } from '$lib/components/ui/separator';
	import * as Card from '$lib/components/ui/card';
	import * as Select from '$lib/components/ui/select';
	import * as Collapsible from '$lib/components/ui/collapsible';
	import * as Tabs from '$lib/components/ui/tabs';
	import * as Table from '$lib/components/ui/table';

	// ── Route param ─────────────────────────────────────────────────────
	let appId = $derived(page.params.id);

	// ── State ───────────────────────────────────────────────────────────
	let loading = $state(true);
	let app = $state<App | null>(null);
	let domain = $state<Domain | null>(null);
	let activeTab = $state('overview');

	// Action states
	let actionLoading = $state(false);
	let startupSaving = $state(false);

	// Git deploy state
	let webhookInfo = $state<WebhookInfo | null>(null);
	let gitSetupLoading = $state(false);
	let gitRemoveDialogOpen = $state(false);

	// Setup form fields
	let gitRepoUrl = $state('');
	let gitBranch = $state('main');
	let deployOnPush = $state(true);
	let buildCommand = $state('');
	let deployCommand = $state('');

	// Editing mode for when git is already configured
	let isEditing = $state(false);

	// Deploy history state
	let deploys: DeployEvent[] = $state([]);
	let deploysLoading = $state(false);
	let expandedDeployId: string | null = $state(null);
	let triggerDeployLoading = $state(false);

	// Copy state for webhook URL
	let copied = $state(false);

	// ── Derived ─────────────────────────────────────────────────────────
	let hasGitDeploy = $derived(app?.git_repo_url != null);
	let gitSetupFormValid = $derived(gitRepoUrl.trim().length > 0);

	let hasActiveDeploy = $derived(
		deploys.some((d) => d.status === 'pending' || d.status === 'running')
	);

	// ── Data loading ────────────────────────────────────────────────────
	async function loadApp() {
		loading = true;
		try {
			// Get all apps to find the one matching our ID
			const allApps = await appsApi.listAll();
			const found = allApps.find((a) => a.id === appId);
			if (!found) {
				toast.error('Application not found');
				goto('/apps');
				return;
			}
			app = found;

			// Load the domain for this app
			try {
				domain = await domainsApi.get(found.domain_id);
			} catch {
				// Domain lookup may fail for admin viewing other accounts
				domain = null;
			}

			// If the app has git deploy configured, load webhook info
			if (found.git_repo_url) {
				await loadWebhookInfo();
			}
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load application');
			goto('/apps');
		} finally {
			loading = false;
		}
	}

	async function loadWebhookInfo() {
		if (!app || !domain) return;
		try {
			const result = await appsApi.getGitDeploy(domain.id, app.id);
			webhookInfo = result.git_deploy;
		} catch {
			// Non-critical -- webhook info may not be available
		}
	}

	async function loadDeploys() {
		if (!app || !domain) return;
		deploysLoading = true;
		try {
			deploys = await appsApi.listDeploys(domain.id, app.id);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load deploy history');
		} finally {
			deploysLoading = false;
		}
	}

	async function refreshApp() {
		if (!app) return;
		try {
			const allApps = await appsApi.listAll();
			const found = allApps.find((a) => a.id === appId);
			if (found) {
				app = found;
			}
		} catch {
			// Silently fail refresh
		}
	}

	onMount(() => {
		loadApp();
	});

	// Auto-refresh deploys when on the history tab and there are active deploys
	let refreshInterval: ReturnType<typeof setInterval> | undefined;
	$effect(() => {
		if (activeTab === 'history' && hasActiveDeploy) {
			refreshInterval = setInterval(() => {
				loadDeploys();
			}, 10000);
		} else if (refreshInterval) {
			clearInterval(refreshInterval);
			refreshInterval = undefined;
		}
		return () => {
			if (refreshInterval) {
				clearInterval(refreshInterval);
			}
		};
	});

	// Load deploys when switching to history tab
	$effect(() => {
		if (activeTab === 'history' && app && domain) {
			loadDeploys();
		}
	});

	// ── Startup mode ────────────────────────────────────────────────────
	async function saveStartupMode(mode: string) {
		if (!app || !domain || mode === (app.startup_mode ?? 'auto')) return;
		startupSaving = true;
		try {
			await appsApi.update(domain.id, app.id, { startup_mode: mode });
			toast.success(
				mode === 'auto'
					? 'The app will start again after a server reboot'
					: 'After a server reboot the app stays stopped until you start it'
			);
			await refreshApp();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to change the startup mode');
		} finally {
			startupSaving = false;
		}
	}

	// ── App Actions ─────────────────────────────────────────────────────
	async function handleStart() {
		if (!app || !domain) return;
		actionLoading = true;
		try {
			await appsApi.start(domain.id, app.id);
			toast.success(`Application "${app.name}" started`);
			await refreshApp();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to start application');
		} finally {
			actionLoading = false;
		}
	}

	async function handleStop() {
		if (!app || !domain) return;
		actionLoading = true;
		try {
			await appsApi.stop(domain.id, app.id);
			toast.success(`Application "${app.name}" stopped`);
			await refreshApp();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to stop application');
		} finally {
			actionLoading = false;
		}
	}

	async function handleRestart() {
		if (!app || !domain) return;
		actionLoading = true;
		try {
			await appsApi.restart(domain.id, app.id);
			toast.success(`Application "${app.name}" restarted`);
			await refreshApp();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to restart application');
		} finally {
			actionLoading = false;
		}
	}

	// ── Git Deploy Actions ──────────────────────────────────────────────
	function populateEditForm() {
		if (!app) return;
		gitRepoUrl = app.git_repo_url ?? '';
		gitBranch = app.git_branch ?? 'main';
		deployOnPush = app.deploy_on_push ?? true;
		buildCommand = app.build_command ?? '';
		deployCommand = app.deploy_command ?? '';
		isEditing = true;
	}

	function resetGitForm() {
		gitRepoUrl = '';
		gitBranch = 'main';
		deployOnPush = true;
		buildCommand = '';
		deployCommand = '';
		isEditing = false;
	}

	async function handleSetupGitDeploy() {
		if (!app || !domain || !gitSetupFormValid) return;
		gitSetupLoading = true;
		try {
			const req: SetupGitDeployRequest = {
				git_repo_url: gitRepoUrl.trim()
			};
			if (gitBranch.trim()) req.git_branch = gitBranch.trim();
			req.deploy_on_push = deployOnPush;
			if (buildCommand.trim()) req.build_command = buildCommand.trim();
			if (deployCommand.trim()) req.deploy_command = deployCommand.trim();

			const info = await appsApi.setupGitDeploy(domain.id, app.id, req);
			webhookInfo = info;
			toast.success('Git deploy configured successfully');
			isEditing = false;
			await refreshApp();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to setup git deploy');
		} finally {
			gitSetupLoading = false;
		}
	}

	async function handleRemoveGitDeploy() {
		if (!app || !domain) return;
		try {
			await appsApi.removeGitDeploy(domain.id, app.id);
			toast.success('Git deploy removed');
			webhookInfo = null;
			resetGitForm();
			await refreshApp();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to remove git deploy');
			throw err;
		}
	}

	async function handleTriggerDeploy() {
		if (!app || !domain) return;
		triggerDeployLoading = true;
		try {
			await appsApi.triggerDeploy(domain.id, app.id);
			toast.success('Deploy triggered successfully');
			// Switch to deploy history tab
			activeTab = 'history';
			await loadDeploys();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to trigger deploy');
		} finally {
			triggerDeployLoading = false;
		}
	}

	// ── Helpers ──────────────────────────────────────────────────────────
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

	function truncateHash(hash: string | null): string {
		if (!hash) return '---';
		return hash.substring(0, 7);
	}

	function formatDuration(startedAt: string | null, completedAt: string | null): string {
		if (!startedAt) return '---';
		const start = new Date(startedAt).getTime();
		const end = completedAt ? new Date(completedAt).getTime() : Date.now();
		const diff = Math.max(0, end - start);
		const seconds = Math.floor(diff / 1000);
		if (seconds < 60) return `${seconds}s`;
		const minutes = Math.floor(seconds / 60);
		const remainingSeconds = seconds % 60;
		return `${minutes}m ${remainingSeconds}s`;
	}

	function copyToClipboard(text: string) {
		navigator.clipboard.writeText(text).then(() => {
			copied = true;
			setTimeout(() => {
				copied = false;
			}, 2000);
		});
	}

	/** Which webhook field last showed the "copied" tick (url | secret | legacy). */
	let copiedWebhookField = $state<string | null>(null);

	function copyWebhookField(field: string, text: string) {
		navigator.clipboard.writeText(text).then(() => {
			copiedWebhookField = field;
			setTimeout(() => {
				if (copiedWebhookField === field) copiedWebhookField = null;
			}, 2000);
		});
	}

	function toggleDeployExpand(deployId: string) {
		expandedDeployId = expandedDeployId === deployId ? null : deployId;
	}

	function deployTriggerLabel(trigger: string): string {
		switch (trigger) {
			case 'webhook':
				return 'Webhook';
			case 'manual':
				return 'Manual';
			case 'initial':
				return 'Initial';
			default:
				return trigger;
		}
	}
</script>

<svelte:head>
	<title>{app ? `${app.name} - App Detail` : 'App Detail'} - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	{#if loading}
		<div class="space-y-4">
			<Skeleton class="h-8 w-48" />
			<Skeleton class="h-4 w-96" />
			<Skeleton class="h-64 w-full" />
		</div>
	{:else if app}
		<!-- Header -->
		<div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
			<div class="flex items-center gap-3">
				<Button variant="ghost" size="icon" class="h-8 w-8" onclick={() => goto('/apps')}>
					<ArrowLeft class="h-4 w-4" />
					<span class="sr-only">Back to Apps</span>
				</Button>
				<div>
					<div class="flex items-center gap-2">
						<h1 class="text-2xl font-bold tracking-tight">{app.name}</h1>
						{#if app.status === 'running'}
							<Badge
								variant="default"
								class="bg-emerald-500/15 text-emerald-600 hover:bg-emerald-500/20 dark:text-emerald-400"
							>
								Running
							</Badge>
						{:else if app.status === 'error'}
							<Badge variant="destructive">Error</Badge>
						{:else}
							<Badge variant="secondary">{app.status ?? 'Stopped'}</Badge>
						{/if}
					</div>
					<p class="text-sm text-muted-foreground">
						{appTypeLabel(app.app_type)} application on {domain?.domain ?? 'unknown domain'}
					</p>
				</div>
			</div>
			<div class="flex items-center gap-2">
				<Button
					variant="outline"
					size="sm"
					disabled={actionLoading}
					onclick={handleStart}
				>
					{#if actionLoading}
						<Loader2 class="mr-2 h-4 w-4 animate-spin" />
					{:else}
						<Play class="mr-2 h-4 w-4" />
					{/if}
					Start
				</Button>
				<Button
					variant="outline"
					size="sm"
					disabled={actionLoading}
					onclick={handleStop}
				>
					{#if actionLoading}
						<Loader2 class="mr-2 h-4 w-4 animate-spin" />
					{:else}
						<Square class="mr-2 h-4 w-4" />
					{/if}
					Stop
				</Button>
				<Button
					variant="outline"
					size="sm"
					disabled={actionLoading}
					onclick={handleRestart}
				>
					{#if actionLoading}
						<Loader2 class="mr-2 h-4 w-4 animate-spin" />
					{:else}
						<RotateCw class="mr-2 h-4 w-4" />
					{/if}
					Restart
				</Button>
			</div>
		</div>

		<!-- Tabs -->
		<Tabs.Root bind:value={activeTab}>
			<Tabs.List>
				<Tabs.Trigger value="overview">
					<Rocket class="mr-2 h-4 w-4" />
					Overview
				</Tabs.Trigger>
				<Tabs.Trigger value="git-deploy">
					<GitBranch class="mr-2 h-4 w-4" />
					Git Deploy
				</Tabs.Trigger>
				<Tabs.Trigger value="history">
					<History class="mr-2 h-4 w-4" />
					Deploy History
				</Tabs.Trigger>
			</Tabs.List>

			<!-- Overview Tab -->
			<Tabs.Content value="overview">
				<div class="grid gap-6 md:grid-cols-2">
					<!-- App Info -->
					<Card.Root>
						<Card.Header>
							<Card.Title>Application Info</Card.Title>
							<Card.Description>Configuration details for this application.</Card.Description>
						</Card.Header>
						<Card.Content>
							<dl class="space-y-3">
								<div class="flex justify-between">
									<dt class="text-sm font-medium text-muted-foreground">Name</dt>
									<dd class="text-sm font-medium">{app.name}</dd>
								</div>
								<Separator />
								<div class="flex justify-between">
									<dt class="text-sm font-medium text-muted-foreground">Type</dt>
									<dd>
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
											<Badge variant="secondary">{app.app_type}</Badge>
										{/if}
									</dd>
								</div>
								<Separator />
								<div class="flex justify-between">
									<dt class="text-sm font-medium text-muted-foreground">Entry Point</dt>
									<dd class="font-mono text-sm">{app.entry_point ?? '---'}</dd>
								</div>
								<Separator />
								<div class="flex justify-between">
									<dt class="text-sm font-medium text-muted-foreground">Port</dt>
									<dd class="font-mono text-sm">{app.port ?? '---'}</dd>
								</div>
								{#if app.app_type !== 'binary'}
								<Separator />
								<div class="flex justify-between">
									<dt class="text-sm font-medium text-muted-foreground">Runtime Version</dt>
									<dd class="text-sm">{app.runtime_version ?? '---'}</dd>
								</div>
								{/if}
								{#if app.app_type === 'binary' && app.args}
								<Separator />
								<div class="flex justify-between">
									<dt class="text-sm font-medium text-muted-foreground">Arguments</dt>
									<dd class="font-mono text-sm">{app.args}</dd>
								</div>
								{/if}
								{#if app.health_check_path}
								<Separator />
								<div class="flex justify-between">
									<dt class="text-sm font-medium text-muted-foreground">Health Check</dt>
									<dd class="font-mono text-sm">{app.health_check_path}</dd>
								</div>
								{/if}
								<Separator />
								<div class="flex items-start justify-between gap-4">
									<dt class="text-sm font-medium text-muted-foreground">
										<label for="app-startup-mode">Startup Mode</label>
									</dt>
									<dd class="flex flex-col items-end gap-1">
										<Select.Root
											type="single"
											value={app.startup_mode ?? 'auto'}
											onValueChange={(v) => {
												if (v) saveStartupMode(v);
											}}
										>
											<Select.Trigger
												id="app-startup-mode"
												size="sm"
												class="w-[120px]"
												disabled={startupSaving}
											>
												<span>{app.startup_mode === 'manual' ? 'Manual' : 'Auto'}</span>
											</Select.Trigger>
											<Select.Content>
												<Select.Item value="auto">Auto</Select.Item>
												<Select.Item value="manual">Manual</Select.Item>
											</Select.Content>
										</Select.Root>
										<p class="max-w-[260px] text-right text-xs text-muted-foreground">
											Auto: starts again after a server reboot. Manual: stays stopped until you start it.
										</p>
									</dd>
								</div>
								<Separator />
								<div class="flex justify-between">
									<dt class="text-sm font-medium text-muted-foreground">Domain</dt>
									<dd class="text-sm">{domain?.domain ?? '---'}</dd>
								</div>
								<Separator />
								<div class="flex justify-between">
									<dt class="text-sm font-medium text-muted-foreground">Created</dt>
									<dd class="text-sm text-muted-foreground">
										{app.created_at ? relativeTime(app.created_at) : '---'}
									</dd>
								</div>
							</dl>
						</Card.Content>
					</Card.Root>

					<!-- Environment Variables -->
					<Card.Root>
						<Card.Header>
							<Card.Title>Environment Variables</Card.Title>
							<Card.Description>Environment variables configured for this app.</Card.Description>
						</Card.Header>
						<Card.Content>
							{#if app.env_vars && Object.keys(app.env_vars).length > 0}
								<div class="max-h-[400px] overflow-auto rounded-md border bg-muted/50 p-4">
									<div class="space-y-2">
										{#each Object.entries(app.env_vars) as [key, value] (key)}
											<div class="flex items-start gap-2 font-mono text-xs">
												<span class="font-semibold text-foreground">{key}</span>
												<span class="text-muted-foreground">=</span>
												<span class="break-all text-muted-foreground">{value}</span>
											</div>
										{/each}
									</div>
								</div>
							{:else}
								<p class="text-sm text-muted-foreground">No environment variables configured.</p>
							{/if}
						</Card.Content>
					</Card.Root>

					<!-- Git Deploy Quick Status (if configured) -->
					{#if hasGitDeploy}
						<Card.Root class="md:col-span-2">
							<Card.Header>
								<Card.Title class="flex items-center gap-2">
									<GitBranch class="h-4 w-4" />
									Git Deploy Active
								</Card.Title>
								<Card.Description>
									This application is configured for automatic deployment from Git.
								</Card.Description>
							</Card.Header>
							<Card.Content>
								<div class="flex flex-wrap items-center gap-4 text-sm">
									<div class="flex items-center gap-2">
										<span class="text-muted-foreground">Repository:</span>
										<code class="rounded bg-muted px-2 py-0.5 font-mono text-xs">
											{app.git_repo_url}
										</code>
									</div>
									<div class="flex items-center gap-2">
										<span class="text-muted-foreground">Branch:</span>
										<Badge variant="outline">{app.git_branch ?? 'main'}</Badge>
									</div>
									<div class="flex items-center gap-2">
										<span class="text-muted-foreground">Auto-deploy:</span>
										<Badge variant={app.deploy_on_push ? 'default' : 'secondary'}>
											{app.deploy_on_push ? 'On' : 'Off'}
										</Badge>
									</div>
								</div>
							</Card.Content>
						</Card.Root>
					{/if}
				</div>
			</Tabs.Content>

			<!-- Git Deploy Tab -->
			<Tabs.Content value="git-deploy">
				{#if hasGitDeploy && !isEditing}
					<!-- Git deploy is configured - show current config -->
					<div class="space-y-6">
						<!-- Current Configuration -->
						<Card.Root>
							<Card.Header>
								<div class="flex items-center justify-between">
									<div>
										<Card.Title>Git Deploy Configuration</Card.Title>
										<Card.Description>
											Your application is linked to a Git repository for automatic deployments.
										</Card.Description>
									</div>
									<div class="flex items-center gap-2">
										<Button variant="outline" size="sm" onclick={populateEditForm}>
											<Settings class="mr-2 h-4 w-4" />
											Edit
										</Button>
										<Button
											variant="outline"
											size="sm"
											disabled={triggerDeployLoading}
											onclick={handleTriggerDeploy}
										>
											{#if triggerDeployLoading}
												<Loader2 class="mr-2 h-4 w-4 animate-spin" />
											{:else}
												<Rocket class="mr-2 h-4 w-4" />
											{/if}
											Deploy Now
										</Button>
									</div>
								</div>
							</Card.Header>
							<Card.Content>
								<dl class="space-y-3">
									<div class="flex justify-between">
										<dt class="text-sm font-medium text-muted-foreground">Repository URL</dt>
										<dd class="font-mono text-sm">{app.git_repo_url}</dd>
									</div>
									<Separator />
									<div class="flex justify-between">
										<dt class="text-sm font-medium text-muted-foreground">Branch</dt>
										<dd>
											<Badge variant="outline">{app.git_branch ?? 'main'}</Badge>
										</dd>
									</div>
									<Separator />
									<div class="flex justify-between">
										<dt class="text-sm font-medium text-muted-foreground">Deploy on Push</dt>
										<dd>
											<Badge variant={app.deploy_on_push ? 'default' : 'secondary'}>
												{app.deploy_on_push ? 'Enabled' : 'Disabled'}
											</Badge>
										</dd>
									</div>
									{#if app.build_command}
										<Separator />
										<div class="flex justify-between">
											<dt class="text-sm font-medium text-muted-foreground">Build Command</dt>
											<dd class="font-mono text-sm">{app.build_command}</dd>
										</div>
									{/if}
									{#if app.deploy_command}
										<Separator />
										<div class="flex justify-between">
											<dt class="text-sm font-medium text-muted-foreground">Deploy Command</dt>
											<dd class="font-mono text-sm">{app.deploy_command}</dd>
										</div>
									{/if}
								</dl>
							</Card.Content>
						</Card.Root>

						<!-- Webhook URL -->
						{#if webhookInfo}
							<Card.Root>
								<Card.Header>
									<Card.Title class="flex items-center gap-2">
										<Webhook class="h-4 w-4" />
										Webhook URL
									</Card.Title>
									<Card.Description>
										Add this URL to your Git provider to enable automatic deployments on push.
									</Card.Description>
								</Card.Header>
								<Card.Content class="space-y-4">
									<div class="space-y-2">
										<Label class="text-xs text-muted-foreground">Payload URL</Label>
										<div class="flex items-center gap-2">
											<code
												class="flex-1 rounded-md border bg-muted px-3 py-2 font-mono text-xs break-all"
											>
												{window.location.origin}{webhookInfo.webhook_url}
											</code>
											<Button
												variant="outline"
												size="icon"
												class="h-9 w-9 shrink-0"
												onclick={() =>
													copyWebhookField(
														'url',
														window.location.origin + webhookInfo!.webhook_url
													)}
											>
												{#if copiedWebhookField === 'url'}
													<Check class="h-4 w-4 text-emerald-500" />
												{:else}
													<Copy class="h-4 w-4" />
												{/if}
												<span class="sr-only">Copy webhook URL</span>
											</Button>
										</div>
									</div>

									<div class="space-y-2">
										<Label class="text-xs text-muted-foreground">Secret</Label>
										<div class="flex items-center gap-2">
											<code
												class="flex-1 rounded-md border bg-muted px-3 py-2 font-mono text-xs break-all"
											>
												{webhookInfo.webhook_secret}
											</code>
											<Button
												variant="outline"
												size="icon"
												class="h-9 w-9 shrink-0"
												onclick={() => copyWebhookField('secret', webhookInfo!.webhook_secret)}
											>
												{#if copiedWebhookField === 'secret'}
													<Check class="h-4 w-4 text-emerald-500" />
												{:else}
													<Copy class="h-4 w-4" />
												{/if}
												<span class="sr-only">Copy webhook secret</span>
											</Button>
										</div>
									</div>

									{#if webhookInfo.webhook_instructions}
										<p class="text-sm whitespace-pre-wrap text-muted-foreground">
											{webhookInfo.webhook_instructions}
										</p>
									{/if}

									{#if webhookInfo.legacy_webhook_url}
										<Collapsible.Root>
											<Collapsible.Trigger
												class="flex w-full items-center justify-between rounded-md border px-3 py-2 text-sm text-muted-foreground hover:bg-muted/50"
											>
												<span>Legacy URL (secret in URL)</span>
												<ChevronDown class="h-4 w-4 shrink-0" />
											</Collapsible.Trigger>
											<Collapsible.Content class="pt-2">
												<p class="mb-2 text-xs text-muted-foreground">
													Older form that carries the secret in the path. Prefer the payload URL
													above with the secret set as a webhook secret.
												</p>
												<div class="flex items-center gap-2">
													<code
														class="flex-1 rounded-md border bg-muted px-3 py-2 font-mono text-xs break-all"
													>
														{window.location.origin}{webhookInfo.legacy_webhook_url}
													</code>
													<Button
														variant="outline"
														size="icon"
														class="h-9 w-9 shrink-0"
														onclick={() =>
															copyWebhookField(
																'legacy',
																window.location.origin +
																	(webhookInfo?.legacy_webhook_url ?? '')
															)}
													>
														{#if copiedWebhookField === 'legacy'}
															<Check class="h-4 w-4 text-emerald-500" />
														{:else}
															<Copy class="h-4 w-4" />
														{/if}
														<span class="sr-only">Copy legacy webhook URL</span>
													</Button>
												</div>
											</Collapsible.Content>
										</Collapsible.Root>
									{/if}

									<Separator />

									<!-- GitHub Setup Instructions -->
									<div class="space-y-2">
										<h4 class="text-sm font-medium">GitHub Setup</h4>
										<ol class="list-inside list-decimal space-y-1 text-sm text-muted-foreground">
											<li>Go to your repository Settings &gt; Webhooks &gt; Add webhook</li>
											<li>Paste the webhook URL above into the "Payload URL" field</li>
											<li>Set Content type to <code class="rounded bg-muted px-1 font-mono text-xs">application/json</code></li>
											<li>Set Secret to the webhook secret shown above</li>
											<li>Select "Just the push event"</li>
											<li>Click "Add webhook"</li>
										</ol>
									</div>

									<Separator />

									<!-- GitLab Setup Instructions -->
									<div class="space-y-2">
										<h4 class="text-sm font-medium">GitLab Setup</h4>
										<ol class="list-inside list-decimal space-y-1 text-sm text-muted-foreground">
											<li>Go to your project Settings &gt; Webhooks</li>
											<li>Paste the webhook URL above</li>
											<li>Set Secret Token to the webhook secret shown above</li>
											<li>Check "Push events"</li>
											<li>Click "Add webhook"</li>
										</ol>
									</div>
								</Card.Content>
							</Card.Root>
						{/if}

						<!-- Danger Zone -->
						<Card.Root class="border-destructive/50">
							<Card.Header>
								<Card.Title class="text-destructive">Danger Zone</Card.Title>
								<Card.Description>
									Remove Git deploy configuration from this application.
								</Card.Description>
							</Card.Header>
							<Card.Content>
								<Button
									variant="destructive"
									size="sm"
									onclick={() => (gitRemoveDialogOpen = true)}
								>
									<Trash2 class="mr-2 h-4 w-4" />
									Remove Git Deploy
								</Button>
							</Card.Content>
						</Card.Root>
					</div>
				{:else}
					<!-- Git deploy not configured OR in edit mode - show setup form -->
					<Card.Root>
						<Card.Header>
							<Card.Title>
								{#if isEditing}
									Edit Git Deploy Configuration
								{:else}
									Setup Git Deploy
								{/if}
							</Card.Title>
							<Card.Description>
								{#if isEditing}
									Update the Git deploy configuration for this application.
								{:else}
									Connect a Git repository to enable automatic deployments via push or webhooks.
								{/if}
							</Card.Description>
						</Card.Header>
						<Card.Content>
							<div class="grid gap-4">
								<div class="grid gap-2">
									<Label for="git-repo-url">Repository URL</Label>
									<Input
										id="git-repo-url"
										placeholder="https://github.com/user/repo.git"
										bind:value={gitRepoUrl}
										disabled={gitSetupLoading}
									/>
									<p class="text-xs text-muted-foreground">
										HTTPS URL of the Git repository. SSH URLs are also supported if an SSH key is configured.
									</p>
								</div>
								<div class="grid grid-cols-2 gap-4">
									<div class="grid gap-2">
										<Label for="git-branch">Branch</Label>
										<Input
											id="git-branch"
											placeholder="main"
											bind:value={gitBranch}
											disabled={gitSetupLoading}
										/>
									</div>
									<div class="grid gap-2">
										<Label for="deploy-on-push">Deploy on Push</Label>
										<div class="flex items-center gap-2 pt-2">
											<Switch
												id="deploy-on-push"
												bind:checked={deployOnPush}
												disabled={gitSetupLoading}
											/>
											<span class="text-sm text-muted-foreground">
												{deployOnPush ? 'Enabled' : 'Disabled'}
											</span>
										</div>
									</div>
								</div>
								<div class="grid gap-2">
									<Label for="build-command">Build Command</Label>
									<Input
										id="build-command"
										placeholder="npm install && npm run build"
										bind:value={buildCommand}
										disabled={gitSetupLoading}
									/>
									<p class="text-xs text-muted-foreground">
										Command to run after pulling code (e.g., install dependencies, build).
									</p>
								</div>
								<div class="grid gap-2">
									<Label for="deploy-command">Deploy Command</Label>
									<Input
										id="deploy-command"
										placeholder="pm2 restart app"
										bind:value={deployCommand}
										disabled={gitSetupLoading}
									/>
									<p class="text-xs text-muted-foreground">
										Command to run after build completes (e.g., restart the application process).
									</p>
								</div>
							</div>
						</Card.Content>
						<Card.Footer class="flex justify-between">
							{#if isEditing}
								<Button
									variant="outline"
									onclick={() => {
										isEditing = false;
										resetGitForm();
									}}
									disabled={gitSetupLoading}
								>
									Cancel
								</Button>
							{:else}
								<div></div>
							{/if}
							<Button
								onclick={handleSetupGitDeploy}
								disabled={gitSetupLoading || !gitSetupFormValid}
							>
								{#if gitSetupLoading}
									<Loader2 class="mr-2 h-4 w-4 animate-spin" />
									{isEditing ? 'Saving...' : 'Setting up...'}
								{:else}
									{#if isEditing}
										Save Changes
									{:else}
										<GitBranch class="mr-2 h-4 w-4" />
										Setup Git Deploy
									{/if}
								{/if}
							</Button>
						</Card.Footer>
					</Card.Root>
				{/if}
			</Tabs.Content>

			<!-- Deploy History Tab -->
			<Tabs.Content value="history">
				<Card.Root>
					<Card.Header>
						<div class="flex items-center justify-between">
							<div>
								<Card.Title>Deploy History</Card.Title>
								<Card.Description>
									Recent deployments for this application.
									{#if hasActiveDeploy}
										<span class="text-amber-500"> (Auto-refreshing...)</span>
									{/if}
								</Card.Description>
							</div>
							{#if hasGitDeploy}
								<Button
									variant="outline"
									size="sm"
									disabled={triggerDeployLoading}
									onclick={handleTriggerDeploy}
								>
									{#if triggerDeployLoading}
										<Loader2 class="mr-2 h-4 w-4 animate-spin" />
									{:else}
										<Rocket class="mr-2 h-4 w-4" />
									{/if}
									Deploy Now
								</Button>
							{/if}
						</div>
					</Card.Header>
					<Card.Content>
						{#if deploysLoading && deploys.length === 0}
							<div class="space-y-3">
								<Skeleton class="h-12 w-full" />
								<Skeleton class="h-12 w-full" />
								<Skeleton class="h-12 w-full" />
							</div>
						{:else if deploys.length === 0}
							<div class="flex flex-col items-center justify-center py-12 text-center">
								<div class="mb-4 rounded-full bg-muted p-3">
									<History class="h-6 w-6 text-muted-foreground" />
								</div>
								<h3 class="text-lg font-medium">No deployments yet</h3>
								<p class="mt-1 text-sm text-muted-foreground">
									{#if hasGitDeploy}
										Push to your repository or click "Deploy Now" to trigger a deployment.
									{:else}
										Configure Git Deploy first to start deploying.
									{/if}
								</p>
							</div>
						{:else}
							<div class="rounded-md border overflow-x-auto">
								<Table.Root>
									<Table.Header>
										<Table.Row>
											<Table.Head class="w-[100px]">Trigger</Table.Head>
											<Table.Head class="w-[100px]">Commit</Table.Head>
											<Table.Head>Message</Table.Head>
											<Table.Head class="w-[100px]">Status</Table.Head>
											<Table.Head class="w-[120px]">Started</Table.Head>
											<Table.Head class="w-[100px]">Duration</Table.Head>
										</Table.Row>
									</Table.Header>
									<Table.Body>
										{#each deploys as deploy (deploy.id)}
											<Table.Row
												class="cursor-pointer hover:bg-muted/50"
												onclick={() => toggleDeployExpand(deploy.id)}
											>
												<Table.Cell>
													{#if deploy.trigger === 'webhook'}
														<Badge variant="default">
															{deployTriggerLabel(deploy.trigger)}
														</Badge>
													{:else if deploy.trigger === 'manual'}
														<Badge variant="secondary">
															{deployTriggerLabel(deploy.trigger)}
														</Badge>
													{:else if deploy.trigger === 'initial'}
														<Badge variant="outline">
															{deployTriggerLabel(deploy.trigger)}
														</Badge>
													{:else}
														<Badge variant="outline">
															{deployTriggerLabel(deploy.trigger)}
														</Badge>
													{/if}
												</Table.Cell>
												<Table.Cell class="font-mono text-xs">
													{truncateHash(deploy.commit_hash)}
												</Table.Cell>
												<Table.Cell class="max-w-[200px] truncate text-sm text-muted-foreground">
													{deploy.commit_message ?? '---'}
												</Table.Cell>
												<Table.Cell>
													{#if deploy.status === 'success' || deploy.status === 'completed'}
														<Badge
															variant="default"
															class="bg-emerald-500/15 text-emerald-600 hover:bg-emerald-500/20 dark:text-emerald-400"
														>
															Success
														</Badge>
													{:else if deploy.status === 'failed' || deploy.status === 'error'}
														<Badge variant="destructive">Failed</Badge>
													{:else if deploy.status === 'running'}
														<Badge
															variant="default"
															class="bg-amber-500/15 text-amber-600 hover:bg-amber-500/20 dark:text-amber-400"
														>
															Running
														</Badge>
													{:else if deploy.status === 'pending'}
														<Badge variant="secondary">Pending</Badge>
													{:else}
														<Badge variant="outline">{deploy.status}</Badge>
													{/if}
												</Table.Cell>
												<Table.Cell class="text-sm text-muted-foreground">
													{deploy.started_at ? relativeTime(deploy.started_at) : '---'}
												</Table.Cell>
												<Table.Cell class="text-sm text-muted-foreground">
													{formatDuration(deploy.started_at, deploy.completed_at)}
												</Table.Cell>
											</Table.Row>
											{#if expandedDeployId === deploy.id}
												<Table.Row>
													<Table.Cell colspan={6} class="p-0">
														<div class="border-t bg-muted/30 p-4">
															<div class="mb-2 flex items-center gap-2 text-xs font-medium text-muted-foreground">
																<Terminal class="h-3.5 w-3.5" />
																Deploy Log
															</div>
															{#if deploy.log}
																<div class="max-h-[300px] overflow-auto rounded-md border bg-zinc-950 p-4">
																	<pre class="whitespace-pre-wrap font-mono text-xs leading-relaxed text-zinc-300">{deploy.log}</pre>
																</div>
															{:else}
																<p class="text-sm text-muted-foreground">No log output available.</p>
															{/if}
														</div>
													</Table.Cell>
												</Table.Row>
											{/if}
										{/each}
									</Table.Body>
								</Table.Root>
							</div>
						{/if}
					</Card.Content>
				</Card.Root>
			</Tabs.Content>
		</Tabs.Root>
	{:else}
		<!-- App not found - should have redirected already -->
		<PageHeader title="Application Not Found" description="The requested application could not be found." />
		<Button onclick={() => goto('/apps')}>
			<ArrowLeft class="mr-2 h-4 w-4" />
			Back to Apps
		</Button>
	{/if}
</div>

<!-- Remove Git Deploy Confirmation -->
<ConfirmDialog
	bind:open={gitRemoveDialogOpen}
	title="Remove Git Deploy"
	description="Are you sure you want to remove the Git deploy configuration? The webhook URL will stop working and automatic deployments will be disabled. This will not affect the deployed application code."
	confirmLabel="Remove"
	onConfirm={handleRemoveGitDeploy}
/>
