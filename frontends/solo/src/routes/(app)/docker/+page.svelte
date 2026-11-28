<script lang="ts">
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		Container,
		Play,
		Square,
		RotateCw,
		Trash2,
		FileText,
		Loader2,
		Plus,
		RefreshCw,
		BarChart3,
		X,
		Pencil,
		GitBranch,
		Rocket,
		History,
		Webhook,
		KeyRound,
		ShieldAlert,
		AlertTriangle,
		ChevronDown,
		HardDrive
	} from '@lucide/svelte';
	import { dockerApi } from '$lib/api/docker';
	import { gitCredentialsApi } from '$lib/api/git-credentials';
	import type {
		DockerContainer,
		CreateDockerContainerRequest,
		CreateDockerfileContainerRequest,
		UpdateDockerContainerRequest,
		DockerContainerStats,
		DockerVolume,
		DockerDeployEvent,
		DockerWebhookInfo,
		GitCredential
	} from '$lib/types';
	import { relativeTime, formatBytes } from '$lib/utils/format';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import { Button } from '$lib/components/ui/button';
	import * as AlertDialog from '$lib/components/ui/alert-dialog';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import { Checkbox } from '$lib/components/ui/checkbox';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Collapsible from '$lib/components/ui/collapsible';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Select from '$lib/components/ui/select';
	import * as Tabs from '$lib/components/ui/tabs';
	import { page } from '$app/state';
	import DockerEngine from '$lib/components/docker/docker-engine.svelte';

	// ── State ──────────────────────────────────────────────────────────
	// Containers or the Docker engine itself (?tab=engine links to the latter).
	let activeTab = $state(page.url.searchParams.get('tab') === 'engine' ? 'engine' : 'containers');
	let containers: DockerContainer[] = $state([]);
	let loading = $state(true);
	let gitCredentials: GitCredential[] = $state([]);

	// Create dialog
	let createDialogOpen = $state(false);
	let createLoading = $state(false);
	let createSourceType: 'image' | 'dockerfile' = $state('image');
	// Image fields
	let containerName = $state('');
	let containerImage = $state('');
	let containerTag = $state('latest');
	// Dockerfile fields
	let dfRepoUrl = $state('');
	let dfBranch = $state('main');
	let dfDockerfilePath = $state('Dockerfile');
	let dfCredentialId: string = $state('');
	let dfDeployOnPush = $state(false);
	// Shared fields
	let containerPort = $state('80');
	let memoryLimit = $state('256');
	let cpuLimit = $state('25');
	let restartPolicy: string = $state('unless-stopped');
	let envVarKeys: string[] = $state([]);
	let envVarValues: string[] = $state([]);
	let volumeEntries: string[] = $state([]);
	let runAsRoot = $state(false);

	// Edit dialog
	let editDialogOpen = $state(false);
	let editLoading = $state(false);
	let editContainer: DockerContainer | null = $state(null);
	let editContainerPort = $state('80');
	let editMemoryLimit = $state('256');
	let editCpuLimit = $state('25');
	let editRestartPolicy: string = $state('unless-stopped');
	let editEnvVarKeys: string[] = $state([]);
	let editEnvVarValues: string[] = $state([]);

	// Delete dialog
	let deleteDialogOpen = $state(false);
	let containerToDelete: DockerContainer | null = $state(null);
	let deleteRemoveVolumes = $state(false);
	let deleting = $state(false);

	// Named volumes
	let volumes: DockerVolume[] = $state([]);
	let volumesLoading = $state(true);
	let volumeDeleteDialogOpen = $state(false);
	let volumeToDelete: DockerVolume | null = $state(null);
	let volumeDeleteError = $state('');
	let volumeDeleting = $state(false);

	// Logs dialog
	let logsDialogOpen = $state(false);
	let logsContainer: DockerContainer | null = $state(null);
	let logsContent = $state('');
	let logsLoading = $state(false);
	let logsLines: string = $state('100');

	// Stats dialog
	let statsDialogOpen = $state(false);
	let statsContainer: DockerContainer | null = $state(null);
	let containerStats: DockerContainerStats | null = $state(null);
	let statsLoading = $state(false);

	// Deploy history dialog
	let deployDialogOpen = $state(false);
	let deployContainer: DockerContainer | null = $state(null);
	let deployEvents: DockerDeployEvent[] = $state([]);
	let deployLoading = $state(false);
	let expandedEventId: string | null = $state(null);

	// Webhook info dialog
	let webhookDialogOpen = $state(false);
	let webhookContainer: DockerContainer | null = $state(null);
	let webhookInfo: DockerWebhookInfo | null = $state(null);
	let webhookLoading = $state(false);

	// Action tracking (start/stop/restart/rebuild per container)
	let actionIds = $state<Set<string>>(new Set());

	// ── Derived ────────────────────────────────────────────────────────
	// `run_as_root` is only offered for image-based containers — the backend
	// request for Dockerfile builds has no such field.
	let rootOptionAvailable = $derived(createSourceType === 'image');

	let cleanedVolumes = $derived(volumeEntries.map((v) => v.trim()).filter((v) => v.length > 0));

	let bindMountVolumes = $derived(cleanedVolumes.filter((v) => v.startsWith('/')));

	// Backend rejects this combination with HTTP 400; catch it before submit.
	let rootBindConflict = $derived(
		rootOptionAvailable && runAsRoot && bindMountVolumes.length > 0
	);

	let createFormValid = $derived(
		!rootBindConflict &&
			(createSourceType === 'image'
				? containerName.trim().length > 0 && containerImage.trim().length > 0
				: containerName.trim().length > 0 && dfRepoUrl.trim().length > 0)
	);

	// ── Data loading ───────────────────────────────────────────────────
	async function loadContainers() {
		loading = true;
		try {
			containers = await dockerApi.list();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load containers');
		} finally {
			loading = false;
		}
	}

	async function loadVolumes() {
		volumesLoading = true;
		try {
			volumes = await dockerApi.listVolumes();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load volumes');
		} finally {
			volumesLoading = false;
		}
	}

	async function loadGitCredentials() {
		try {
			gitCredentials = await gitCredentialsApi.list();
		} catch {
			// Non-critical, credential dropdown will just be empty
		}
	}

	onMount(() => {
		loadContainers();
		loadVolumes();
		loadGitCredentials();
	});

	// ── Create Container ─────────────────────────────────────────────
	function resetCreateForm() {
		createSourceType = 'image';
		containerName = '';
		containerImage = '';
		containerTag = 'latest';
		dfRepoUrl = '';
		dfBranch = 'main';
		dfDockerfilePath = 'Dockerfile';
		dfCredentialId = '';
		dfDeployOnPush = false;
		containerPort = '80';
		memoryLimit = '256';
		cpuLimit = '25';
		restartPolicy = 'unless-stopped';
		envVarKeys = [];
		envVarValues = [];
		volumeEntries = [];
		runAsRoot = false;
	}

	function openCreateDialog() {
		resetCreateForm();
		loadGitCredentials();
		createDialogOpen = true;
	}

	function addEnvVar() {
		envVarKeys = [...envVarKeys, ''];
		envVarValues = [...envVarValues, ''];
	}

	function removeEnvVar(index: number) {
		envVarKeys = envVarKeys.filter((_, i) => i !== index);
		envVarValues = envVarValues.filter((_, i) => i !== index);
	}

	function addVolume() {
		volumeEntries = [...volumeEntries, ''];
	}

	function removeVolume(index: number) {
		volumeEntries = volumeEntries.filter((_, i) => i !== index);
	}

	async function handleCreate() {
		if (!createFormValid) return;

		createLoading = true;
		try {
			// Build env vars
			const envObj: Record<string, string> = {};
			for (let i = 0; i < envVarKeys.length; i++) {
				const key = envVarKeys[i]?.trim();
				if (key) {
					envObj[key] = envVarValues[i] ?? '';
				}
			}

			if (createSourceType === 'image') {
				const request: CreateDockerContainerRequest = {
					name: containerName.trim(),
					image: containerImage.trim(),
					tag: containerTag.trim() || 'latest',
					container_port: parseInt(containerPort) || 80,
					memory_limit_mb: parseInt(memoryLimit) || 256,
					cpu_limit_pct: parseInt(cpuLimit) || 25,
					restart_policy: restartPolicy,
					run_as_root: runAsRoot
				};
				if (Object.keys(envObj).length > 0) request.env_vars = envObj;
				if (cleanedVolumes.length > 0) request.volumes = cleanedVolumes;
				await dockerApi.create(request);
				toast.success('Container created successfully');
			} else {
				const request: CreateDockerfileContainerRequest = {
					name: containerName.trim(),
					git_repo_url: dfRepoUrl.trim(),
					git_branch: dfBranch.trim() || 'main',
					dockerfile_path: dfDockerfilePath.trim() || 'Dockerfile',
					deploy_on_push: dfDeployOnPush,
					container_port: parseInt(containerPort) || 80,
					memory_limit_mb: parseInt(memoryLimit) || 256,
					cpu_limit_pct: parseInt(cpuLimit) || 25,
					restart_policy: restartPolicy
				};
				if (dfCredentialId) request.credential_id = dfCredentialId;
				if (Object.keys(envObj).length > 0) request.env_vars = envObj;
				if (cleanedVolumes.length > 0) request.volumes = cleanedVolumes;
				await dockerApi.createFromDockerfile(request);
				toast.success('Dockerfile container created. Build started in background.');
			}

			createDialogOpen = false;
			await loadContainers();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to create container');
		} finally {
			createLoading = false;
		}
	}

	// ── Edit Container ───────────────────────────────────────────────
	function openEditDialog(c: DockerContainer) {
		editContainer = c;
		editContainerPort = String(c.container_port ?? 80);
		editMemoryLimit = String(c.memory_limit_mb ?? 256);
		editCpuLimit = String(c.cpu_limit_pct ?? 25);
		editRestartPolicy = c.restart_policy ?? 'unless-stopped';

		editEnvVarKeys = [];
		editEnvVarValues = [];
		if (c.env_vars && typeof c.env_vars === 'object') {
			for (const [key, val] of Object.entries(c.env_vars)) {
				editEnvVarKeys = [...editEnvVarKeys, key];
				editEnvVarValues = [...editEnvVarValues, String(val)];
			}
		}

		editDialogOpen = true;
	}

	function addEditEnvVar() {
		editEnvVarKeys = [...editEnvVarKeys, ''];
		editEnvVarValues = [...editEnvVarValues, ''];
	}

	function removeEditEnvVar(index: number) {
		editEnvVarKeys = editEnvVarKeys.filter((_, i) => i !== index);
		editEnvVarValues = editEnvVarValues.filter((_, i) => i !== index);
	}

	async function handleEdit() {
		if (!editContainer) return;

		editLoading = true;
		try {
			const request: UpdateDockerContainerRequest = {
				container_port: parseInt(editContainerPort) || 80,
				memory_limit_mb: parseInt(editMemoryLimit) || 256,
				cpu_limit_pct: parseInt(editCpuLimit) || 25,
				restart_policy: editRestartPolicy
			};

			const envObj: Record<string, string> = {};
			for (let i = 0; i < editEnvVarKeys.length; i++) {
				const key = editEnvVarKeys[i]?.trim();
				if (key) {
					envObj[key] = editEnvVarValues[i] ?? '';
				}
			}
			request.env_vars = envObj;

			await dockerApi.update(editContainer.id, request);
			// Memory/CPU are applied to the running container immediately; the
			// rest of the form only takes effect once the container is rebuilt.
			toast.success('Limits applied.', {
				description:
					'Port, environment and restart-policy changes take effect after Rebuild.'
			});
			editDialogOpen = false;
			await loadContainers();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update container');
		} finally {
			editLoading = false;
		}
	}

	// ── Container Actions ────────────────────────────────────────────
	function addActionId(id: string) {
		actionIds = new Set([...actionIds, id]);
	}

	function removeActionId(id: string) {
		const cleared = new Set(actionIds);
		cleared.delete(id);
		actionIds = cleared;
	}

	async function handleStart(c: DockerContainer) {
		addActionId(c.id);
		try {
			await dockerApi.start(c.id);
			toast.success(`Container "${c.name}" started`);
			await loadContainers();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to start container');
		} finally {
			removeActionId(c.id);
		}
	}

	async function handleStop(c: DockerContainer) {
		addActionId(c.id);
		try {
			await dockerApi.stop(c.id);
			toast.success(`Container "${c.name}" stopped`);
			await loadContainers();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to stop container');
		} finally {
			removeActionId(c.id);
		}
	}

	async function handleRestart(c: DockerContainer) {
		addActionId(c.id);
		try {
			await dockerApi.restart(c.id);
			toast.success(`Container "${c.name}" restarted`);
			await loadContainers();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to restart container');
		} finally {
			removeActionId(c.id);
		}
	}

	async function handleRebuild(c: DockerContainer) {
		addActionId(c.id);
		try {
			await dockerApi.rebuild(c.id);
			if (c.source_type === 'dockerfile') {
				toast.success(`Build triggered for "${c.name}"`);
			} else {
				toast.success(`Container "${c.name}" rebuilt and started`);
			}
			await loadContainers();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to rebuild container');
		} finally {
			removeActionId(c.id);
		}
	}

	async function handleDeploy(c: DockerContainer) {
		addActionId(c.id);
		try {
			await dockerApi.triggerDeploy(c.id);
			toast.success(`Build triggered for "${c.name}"`);
			await loadContainers();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to trigger deploy');
		} finally {
			removeActionId(c.id);
		}
	}

	// ── Delete Container ─────────────────────────────────────────────
	function openDeleteDialog(c: DockerContainer) {
		containerToDelete = c;
		deleteRemoveVolumes = false;
		deleteDialogOpen = true;
	}

	async function handleDelete() {
		if (!containerToDelete) return;

		const name = containerToDelete.name;
		const askedForVolumes = deleteRemoveVolumes;
		deleting = true;
		try {
			const result = await dockerApi.delete(containerToDelete.id, {
				removeVolumes: askedForVolumes
			});
			// `volumes_removed` is false when the named volumes are still
			// mounted by another container, so report what actually happened.
			if (askedForVolumes) {
				toast.success(
					result.volumes_removed
						? `Container "${name}" and its named volumes deleted`
						: `Container "${name}" deleted. No volumes were removed (still in use by other containers).`
				);
			} else {
				toast.success(`Container "${name}" deleted. Named volumes were kept.`);
			}
			containerToDelete = null;
			deleteDialogOpen = false;
			loadContainers().catch(() => {
				toast.error('Failed to refresh containers');
			});
			loadVolumes().catch(() => {
				/* the toast from loadVolumes is enough */
			});
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete container');
		} finally {
			deleting = false;
		}
	}

	// ── Volumes ──────────────────────────────────────────────────────
	function openVolumeDeleteDialog(v: DockerVolume) {
		volumeToDelete = v;
		volumeDeleteError = '';
		volumeDeleteDialogOpen = true;
	}

	async function handleDeleteVolume() {
		if (!volumeToDelete) return;

		const name = volumeToDelete.short_name || volumeToDelete.name;
		volumeDeleting = true;
		volumeDeleteError = '';
		try {
			await dockerApi.deleteVolume(volumeToDelete.name);
			toast.success(`Volume "${name}" deleted`);
			volumeToDelete = null;
			volumeDeleteDialogOpen = false;
			await loadVolumes();
		} catch (err) {
			// A 409 names the containers still mounting the volume — keep the
			// dialog open and show that text where the user is looking.
			volumeDeleteError = err instanceof Error ? err.message : 'Failed to delete volume';
		} finally {
			volumeDeleting = false;
		}
	}

	// ── Logs Viewer ──────────────────────────────────────────────────
	async function openLogsDialog(c: DockerContainer) {
		logsContainer = c;
		logsContent = '';
		logsLoading = true;
		logsLines = '100';
		logsDialogOpen = true;

		try {
			const result = await dockerApi.getLogs(c.id, 100);
			logsContent = result.logs;
		} catch (err) {
			logsContent = err instanceof Error ? err.message : 'Failed to load logs';
		} finally {
			logsLoading = false;
		}
	}

	async function refreshLogs() {
		if (!logsContainer) return;
		logsLoading = true;
		try {
			const result = await dockerApi.getLogs(logsContainer.id, parseInt(logsLines) || 100);
			logsContent = result.logs;
		} catch (err) {
			logsContent = err instanceof Error ? err.message : 'Failed to load logs';
		} finally {
			logsLoading = false;
		}
	}

	// ── Stats Viewer ─────────────────────────────────────────────────
	async function openStatsDialog(c: DockerContainer) {
		statsContainer = c;
		containerStats = null;
		statsLoading = true;
		statsDialogOpen = true;

		try {
			containerStats = await dockerApi.getStats(c.id);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load stats');
			containerStats = null;
		} finally {
			statsLoading = false;
		}
	}

	async function refreshStats() {
		if (!statsContainer) return;
		statsLoading = true;
		try {
			containerStats = await dockerApi.getStats(statsContainer.id);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to refresh stats');
		} finally {
			statsLoading = false;
		}
	}

	// ── Deploy History ───────────────────────────────────────────────
	async function openDeployDialog(c: DockerContainer) {
		deployContainer = c;
		deployEvents = [];
		deployLoading = true;
		expandedEventId = null;
		deployDialogOpen = true;

		try {
			deployEvents = await dockerApi.listDeploys(c.id);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load deploy history');
		} finally {
			deployLoading = false;
		}
	}

	function toggleEventLog(eventId: string) {
		expandedEventId = expandedEventId === eventId ? null : eventId;
	}

	function deployStatusBadge(status: string): { class: string; label: string } {
		switch (status) {
			case 'success':
				return {
					class: 'bg-emerald-500/15 text-emerald-600 hover:bg-emerald-500/20 dark:text-emerald-400',
					label: 'Success'
				};
			case 'failed':
				return { class: '', label: 'Failed' };
			case 'building':
				return {
					class: 'bg-blue-500/15 text-blue-600 hover:bg-blue-500/20 dark:text-blue-400',
					label: 'Building'
				};
			case 'deploying':
				return {
					class: 'bg-purple-500/15 text-purple-600 hover:bg-purple-500/20 dark:text-purple-400',
					label: 'Deploying'
				};
			default:
				return {
					class: 'bg-amber-500/15 text-amber-600 hover:bg-amber-500/20 dark:text-amber-400',
					label: status
				};
		}
	}

	// ── Webhook Info ─────────────────────────────────────────────────
	async function openWebhookDialog(c: DockerContainer) {
		webhookContainer = c;
		webhookInfo = null;
		webhookLoading = true;
		webhookDialogOpen = true;

		try {
			webhookInfo = await dockerApi.getGitDeploy(c.id);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load webhook info');
		} finally {
			webhookLoading = false;
		}
	}

	// ── Helpers ──────────────────────────────────────────────────────
	function isDockerfile(c: DockerContainer): boolean {
		return c.source_type === 'dockerfile';
	}

	function repoShortName(url: string): string {
		return url
			.replace(/^https?:\/\//, '')
			.replace(/\.git$/, '')
			.replace(/^github\.com\//, '')
			.replace(/^gitlab\.com\//, '');
	}
</script>

<svelte:head>
	<title>{pageTitle('Docker', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Docker Containers"
		description="Create and manage Docker containers with resource limits."
	>
		{#snippet actions()}
			<a href="/docker/credentials">
				<Button variant="outline">
					<KeyRound class="mr-2 h-4 w-4" />
					Manage Credentials
				</Button>
			</a>
		{/snippet}
	</PageHeader>

	<Tabs.Root bind:value={activeTab}>
		<Tabs.List>
			<Tabs.Trigger value="containers">Containers</Tabs.Trigger>
			<Tabs.Trigger value="engine" data-testid="docker-tab-engine">Docker engine</Tabs.Trigger>
		</Tabs.List>
		<Tabs.Content value="containers" class="mt-4 space-y-6">
	{#if loading}
		<div class="space-y-4">
			<Skeleton class="h-12 w-full" />
			<Skeleton class="h-12 w-full" />
			<Skeleton class="h-12 w-full" />
		</div>
	{:else if containers.length === 0}
		<EmptyState
			icon={Container}
			title="No Docker containers"
			description="Create a Docker container from an image or build from a Dockerfile."
		>
			{#snippet actions()}
				<Button onclick={openCreateDialog}>
					<Plus class="mr-2 h-4 w-4" />
					Create Container
				</Button>
			{/snippet}
		</EmptyState>
	{:else}
		<Card.Root>
			<Card.Header>
				<Card.Title>Containers</Card.Title>
				<Card.Description>
					{containers.length} container{containers.length !== 1 ? 's' : ''}
				</Card.Description>
			</Card.Header>
			<Card.Content>
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Name</Table.Head>
								<Table.Head>Source</Table.Head>
								<Table.Head>Status</Table.Head>
								<Table.Head>Port</Table.Head>
								<Table.Head>Memory</Table.Head>
								<Table.Head>CPU</Table.Head>
								<Table.Head>Created</Table.Head>
								<Table.Head class="w-[260px]">Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each containers as c (c.id)}
								<Table.Row>
									<Table.Cell class="font-medium">
										<div class="flex items-center gap-1.5">
											<span>{c.name}</span>
											{#if c.run_as_root}
												<Badge
													variant="secondary"
													class="gap-1 px-1.5 py-0 text-xs font-normal"
													title="Runs as root inside the container (named volumes only)"
												>
													<ShieldAlert class="h-3 w-3" />
													root
												</Badge>
											{/if}
										</div>
									</Table.Cell>
									<Table.Cell>
										{#if isDockerfile(c)}
											<div class="flex items-center gap-1.5">
												<GitBranch class="h-3.5 w-3.5 text-muted-foreground" />
												<span class="font-mono text-xs text-muted-foreground max-w-[180px] truncate" title={c.git_repo_url ?? ''}>
													{c.git_repo_url ? repoShortName(c.git_repo_url) : '---'}
												</span>
												{#if c.git_branch}
													<Badge variant="secondary" class="text-xs px-1.5 py-0">
														{c.git_branch}
													</Badge>
												{/if}
											</div>
										{:else}
											<span class="font-mono text-sm text-muted-foreground">
												{c.image}:{c.tag}
											</span>
										{/if}
									</Table.Cell>
									<Table.Cell>
										{#if c.status === 'running'}
											<Badge
												variant="default"
												class="bg-emerald-500/15 text-emerald-600 hover:bg-emerald-500/20 dark:text-emerald-400"
											>
												Running
											</Badge>
										{:else if c.status === 'stopped'}
											<Badge
												variant="default"
												class="bg-amber-500/15 text-amber-600 hover:bg-amber-500/20 dark:text-amber-400"
											>
												Stopped
											</Badge>
										{:else if c.status === 'building'}
											<Badge
												variant="default"
												class="bg-blue-500/15 text-blue-600 hover:bg-blue-500/20 dark:text-blue-400"
											>
												<Loader2 class="mr-1 h-3 w-3 animate-spin" />
												Building
											</Badge>
										{:else if c.status === 'deploying'}
											<Badge
												variant="default"
												class="bg-purple-500/15 text-purple-600 hover:bg-purple-500/20 dark:text-purple-400"
											>
												<Loader2 class="mr-1 h-3 w-3 animate-spin" />
												Deploying
											</Badge>
										{:else if c.status === 'error'}
											<Badge variant="destructive">Error</Badge>
										{:else}
											<Badge variant="secondary">
												{c.status ?? 'Created'}
											</Badge>
										{/if}
									</Table.Cell>
									<Table.Cell class="font-mono text-sm text-muted-foreground">
										{c.port ?? '---'}:{c.container_port ?? 80}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{c.memory_limit_mb ?? 256} MB
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{c.cpu_limit_pct ?? 25}%
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{c.created_at ? relativeTime(c.created_at) : '---'}
									</Table.Cell>
									<Table.Cell>
										<div class="flex items-center gap-1">
											{#if c.status === 'stopped' || c.status === 'created' || c.status === 'error'}
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													title="Start"
													disabled={actionIds.has(c.id)}
													onclick={() => handleStart(c)}
												>
													{#if actionIds.has(c.id)}
														<Loader2 class="h-3.5 w-3.5 animate-spin" />
													{:else}
														<Play class="h-3.5 w-3.5" />
													{/if}
													<span class="sr-only">Start {c.name}</span>
												</Button>
											{/if}
											{#if c.status === 'running'}
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													title="Stop"
													disabled={actionIds.has(c.id)}
													onclick={() => handleStop(c)}
												>
													{#if actionIds.has(c.id)}
														<Loader2 class="h-3.5 w-3.5 animate-spin" />
													{:else}
														<Square class="h-3.5 w-3.5" />
													{/if}
													<span class="sr-only">Stop {c.name}</span>
												</Button>
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													title="Restart"
													disabled={actionIds.has(c.id)}
													onclick={() => handleRestart(c)}
												>
													{#if actionIds.has(c.id)}
														<Loader2 class="h-3.5 w-3.5 animate-spin" />
													{:else}
														<RotateCw class="h-3.5 w-3.5" />
													{/if}
													<span class="sr-only">Restart {c.name}</span>
												</Button>
											{/if}
											{#if isDockerfile(c)}
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													title="Deploy"
													disabled={actionIds.has(c.id)}
													onclick={() => handleDeploy(c)}
												>
													{#if actionIds.has(c.id)}
														<Loader2 class="h-3.5 w-3.5 animate-spin" />
													{:else}
														<Rocket class="h-3.5 w-3.5" />
													{/if}
													<span class="sr-only">Deploy {c.name}</span>
												</Button>
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													title="Deploy History"
													onclick={() => openDeployDialog(c)}
												>
													<History class="h-3.5 w-3.5" />
													<span class="sr-only">Deploy History {c.name}</span>
												</Button>
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													title="Webhook"
													onclick={() => openWebhookDialog(c)}
												>
													<Webhook class="h-3.5 w-3.5" />
													<span class="sr-only">Webhook {c.name}</span>
												</Button>
											{:else}
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													title="Rebuild"
													disabled={actionIds.has(c.id)}
													onclick={() => handleRebuild(c)}
												>
													{#if actionIds.has(c.id)}
														<Loader2 class="h-3.5 w-3.5 animate-spin" />
													{:else}
														<RefreshCw class="h-3.5 w-3.5" />
													{/if}
													<span class="sr-only">Rebuild {c.name}</span>
												</Button>
											{/if}
											<Button
												variant="ghost"
												size="icon"
												class="h-8 w-8"
												title="Logs"
												onclick={() => openLogsDialog(c)}
											>
												<FileText class="h-3.5 w-3.5" />
												<span class="sr-only">Logs for {c.name}</span>
											</Button>
											{#if c.status === 'running'}
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													title="Stats"
													onclick={() => openStatsDialog(c)}
												>
													<BarChart3 class="h-3.5 w-3.5" />
													<span class="sr-only">Stats for {c.name}</span>
												</Button>
											{/if}
											<Button
												variant="ghost"
												size="icon"
												class="h-8 w-8"
												title="Edit"
												onclick={() => openEditDialog(c)}
											>
												<Pencil class="h-3.5 w-3.5" />
												<span class="sr-only">Edit {c.name}</span>
											</Button>
											<Button
												variant="ghost"
												size="icon"
												class="h-8 w-8 text-destructive hover:text-destructive"
												title="Delete"
												onclick={() => openDeleteDialog(c)}
											>
												<Trash2 class="h-3.5 w-3.5" />
												<span class="sr-only">Delete {c.name}</span>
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
						Create Container
					</Button>
				</div>
			</Card.Content>
		</Card.Root>
	{/if}

	<!-- Named Volumes -->
	{#if volumesLoading}
		<Skeleton class="h-24 w-full" />
	{:else if volumes.length > 0}
		<Card.Root>
			<Card.Header>
				<div class="flex items-start justify-between gap-4">
					<div>
						<Card.Title class="flex items-center gap-2">
							<HardDrive class="h-4 w-4" />
							Volumes
						</Card.Title>
						<Card.Description>
							Named volumes hold container data across rebuilds. A volume can only be
							deleted once no container mounts it.
						</Card.Description>
					</div>
					<Button
						variant="outline"
						size="icon"
						class="h-8 w-8 shrink-0"
						title="Refresh volumes"
						onclick={() => loadVolumes()}
					>
						<RefreshCw class="h-3.5 w-3.5" />
						<span class="sr-only">Refresh volumes</span>
					</Button>
				</div>
			</Card.Header>
			<Card.Content>
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Name</Table.Head>
								<Table.Head>Status</Table.Head>
								<Table.Head>Used by</Table.Head>
								<Table.Head class="w-[80px] text-right">Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each volumes as v (v.name)}
								<Table.Row>
									<Table.Cell class="font-medium">
										<span class="font-mono text-sm">{v.short_name}</span>
										<div class="font-mono text-xs text-muted-foreground">{v.name}</div>
									</Table.Cell>
									<Table.Cell>
										{#if v.in_use}
											<Badge
												variant="default"
												class="bg-emerald-500/15 text-emerald-600 hover:bg-emerald-500/20 dark:text-emerald-400"
											>
												In use
											</Badge>
										{:else}
											<Badge variant="secondary">Unused</Badge>
										{/if}
									</Table.Cell>
									<Table.Cell>
										{#if v.used_by.length > 0}
											<div class="flex flex-wrap gap-1">
												{#each v.used_by as containerName (containerName)}
													<Badge variant="outline" class="font-mono text-xs px-1.5 py-0">
														{containerName}
													</Badge>
												{/each}
											</div>
										{:else}
											<span class="text-sm text-muted-foreground">---</span>
										{/if}
									</Table.Cell>
									<Table.Cell class="text-right">
										<Button
											variant="ghost"
											size="icon"
											class="h-8 w-8 text-destructive hover:text-destructive"
											title={v.in_use
												? 'In use by a container - stop and delete it first'
												: 'Delete volume'}
											disabled={v.in_use}
											onclick={() => openVolumeDeleteDialog(v)}
										>
											<Trash2 class="h-3.5 w-3.5" />
											<span class="sr-only">Delete volume {v.short_name}</span>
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
		</Tabs.Content>
		<Tabs.Content value="engine" class="mt-4">
			<DockerEngine />
		</Tabs.Content>
	</Tabs.Root>
</div>

<!-- Create Container Dialog -->
<Dialog.Root bind:open={createDialogOpen}>
	<Dialog.Content class="sm:max-w-[550px] max-h-[90vh] overflow-y-auto">
		<Dialog.Header>
			<Dialog.Title>Create Docker Container</Dialog.Title>
			<Dialog.Description>
				Configure and deploy a new Docker container.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<!-- Source Type Toggle -->
			<div class="grid gap-2">
				<Label>Source Type</Label>
				<div class="flex rounded-lg border p-1">
					<button
						class="flex-1 rounded-md px-3 py-1.5 text-sm font-medium transition-colors {createSourceType === 'image' ? 'bg-primary text-primary-foreground' : 'text-muted-foreground hover:text-foreground'}"
						onclick={() => (createSourceType = 'image')}
						disabled={createLoading}
					>
						Image
					</button>
					<button
						class="flex-1 rounded-md px-3 py-1.5 text-sm font-medium transition-colors {createSourceType === 'dockerfile' ? 'bg-primary text-primary-foreground' : 'text-muted-foreground hover:text-foreground'}"
						onclick={() => {
							createSourceType = 'dockerfile';
							runAsRoot = false;
						}}
						disabled={createLoading}
					>
						Dockerfile
					</button>
				</div>
			</div>

			<div class="grid gap-2">
				<Label for="c-name">Container Name</Label>
				<Input
					id="c-name"
					placeholder="my-container"
					bind:value={containerName}
					disabled={createLoading}
				/>
			</div>

			{#if createSourceType === 'image'}
				<!-- Image-based fields -->
				<div class="grid grid-cols-2 gap-4">
					<div class="grid gap-2">
						<Label for="c-image">Image</Label>
						<Input
							id="c-image"
							placeholder="nginx"
							bind:value={containerImage}
							disabled={createLoading}
						/>
					</div>
					<div class="grid gap-2">
						<Label for="c-tag">Tag</Label>
						<Input
							id="c-tag"
							placeholder="latest"
							bind:value={containerTag}
							disabled={createLoading}
						/>
					</div>
				</div>
			{:else}
				<!-- Dockerfile-based fields -->
				<div class="grid gap-2">
					<Label for="c-cred">Git Credential</Label>
					<Select.Root
						type="single"
						value={dfCredentialId}
						onValueChange={(v) => {
							dfCredentialId = v ?? '';
						}}
					>
						<Select.Trigger id="c-cred" class="w-full" disabled={createLoading}>
							<span>
								{#if dfCredentialId}
									{gitCredentials.find((c) => c.id === dfCredentialId)?.name ?? 'Selected'}
								{:else}
									None (public repo)
								{/if}
							</span>
						</Select.Trigger>
						<Select.Content>
							<Select.Item value="">None (public repo)</Select.Item>
							{#each gitCredentials as cred (cred.id)}
								<Select.Item value={cred.id}>{cred.name}</Select.Item>
							{/each}
						</Select.Content>
					</Select.Root>
					{#if gitCredentials.length === 0}
						<p class="text-xs text-muted-foreground">
							No credentials configured. <a href="/docker/credentials" class="text-primary hover:underline">Add one</a> for private repos.
						</p>
					{/if}
				</div>
				<div class="grid gap-2">
					<Label for="c-repo">Repository URL</Label>
					<Input
						id="c-repo"
						placeholder="https://github.com/user/repo.git"
						bind:value={dfRepoUrl}
						disabled={createLoading}
					/>
				</div>
				<div class="grid grid-cols-2 gap-4">
					<div class="grid gap-2">
						<Label for="c-branch">Branch</Label>
						<Input
							id="c-branch"
							placeholder="main"
							bind:value={dfBranch}
							disabled={createLoading}
						/>
					</div>
					<div class="grid gap-2">
						<Label for="c-dockerfile">Dockerfile Path</Label>
						<Input
							id="c-dockerfile"
							placeholder="Dockerfile"
							bind:value={dfDockerfilePath}
							disabled={createLoading}
						/>
					</div>
				</div>
				<div class="flex items-center gap-2">
					<input
						type="checkbox"
						id="c-autopush"
						bind:checked={dfDeployOnPush}
						disabled={createLoading}
						class="h-4 w-4 rounded border-input"
					/>
					<Label for="c-autopush" class="text-sm font-normal">
						Auto-deploy on push (via webhook)
					</Label>
				</div>
			{/if}

			<!-- Shared fields -->
			<div class="grid grid-cols-3 gap-4">
				<div class="grid gap-2">
					<Label for="c-port">Container Port</Label>
					<Input
						id="c-port"
						type="number"
						placeholder="80"
						bind:value={containerPort}
						disabled={createLoading}
					/>
				</div>
				<div class="grid gap-2">
					<Label for="c-mem">Memory (MB)</Label>
					<Input
						id="c-mem"
						type="number"
						placeholder="256"
						bind:value={memoryLimit}
						disabled={createLoading}
					/>
				</div>
				<div class="grid gap-2">
					<Label for="c-cpu">CPU (%)</Label>
					<Input
						id="c-cpu"
						type="number"
						placeholder="25"
						bind:value={cpuLimit}
						disabled={createLoading}
					/>
				</div>
			</div>
			<div class="grid gap-2">
				<Label for="c-restart">Restart Policy</Label>
				<Select.Root
					type="single"
					value={restartPolicy}
					onValueChange={(v) => {
						if (v) restartPolicy = v;
					}}
				>
					<Select.Trigger id="c-restart" class="w-full" disabled={createLoading}>
						<span>{restartPolicy}</span>
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="unless-stopped">unless-stopped</Select.Item>
						<Select.Item value="always">always</Select.Item>
						<Select.Item value="on-failure">on-failure</Select.Item>
						<Select.Item value="no">no</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>

			<!-- Environment Variables -->
			<div class="grid gap-2">
				<div class="flex items-center justify-between">
					<Label>Environment Variables</Label>
					<Button variant="outline" size="sm" onclick={addEnvVar} disabled={createLoading}>
						<Plus class="mr-1 h-3 w-3" />
						Add
					</Button>
				</div>
				{#each envVarKeys as _, i}
					<div class="flex items-center gap-2">
						<Input
							placeholder="KEY"
							bind:value={envVarKeys[i]}
							class="font-mono text-sm"
							disabled={createLoading}
						/>
						<span class="text-muted-foreground">=</span>
						<Input
							placeholder="value"
							bind:value={envVarValues[i]}
							class="font-mono text-sm"
							disabled={createLoading}
						/>
						<Button
							variant="ghost"
							size="icon"
							class="h-8 w-8 shrink-0"
							onclick={() => removeEnvVar(i)}
							disabled={createLoading}
						>
							<X class="h-3.5 w-3.5" />
						</Button>
					</div>
				{/each}
			</div>

			<!-- Volumes -->
			<div class="grid gap-2">
				<div class="flex items-center justify-between">
					<Label>Volumes</Label>
					<Button variant="outline" size="sm" onclick={addVolume} disabled={createLoading}>
						<Plus class="mr-1 h-3 w-3" />
						Add
					</Button>
				</div>
				{#each volumeEntries as _, i}
					<div class="flex items-center gap-2">
						<Input
							placeholder="dbdata:/var/lib/mysql"
							bind:value={volumeEntries[i]}
							class="font-mono text-sm"
							disabled={createLoading}
						/>
						<Button
							variant="ghost"
							size="icon"
							class="h-8 w-8 shrink-0"
							onclick={() => removeVolume(i)}
							disabled={createLoading}
						>
							<X class="h-3.5 w-3.5" />
							<span class="sr-only">Remove volume {i + 1}</span>
						</Button>
					</div>
				{/each}
				<p class="text-xs text-muted-foreground">
					Two forms are accepted: a host bind mount
					<code class="bg-muted px-1 rounded">/home/&hellip;/data:/data</code> (path must be inside
					your home directory), or a named volume
					<code class="bg-muted px-1 rounded">name:/path</code> such as
					<code class="bg-muted px-1 rounded">dbdata:/var/lib/mysql</code>.
				</p>
			</div>

			<!-- Run as root (image-based containers only) -->
			{#if rootOptionAvailable}
				<div class="grid gap-2">
					<div class="flex items-start gap-2">
						<Checkbox
							id="c-run-as-root"
							checked={runAsRoot}
							onCheckedChange={(checked) => (runAsRoot = checked === true)}
							disabled={createLoading}
							class="mt-0.5"
						/>
						<div class="grid gap-1">
							<Label for="c-run-as-root" class="text-sm font-normal">
								Run as root inside the container
							</Label>
							<p class="text-xs text-muted-foreground">
								Needed by official images such as nginx, mysql, postgres, redis. Root containers
								cannot bind-mount host paths; use named volumes (e.g. dbdata:/var/lib/mysql).
							</p>
						</div>
					</div>
					{#if rootBindConflict}
						<div
							class="flex items-start gap-2 rounded-md border border-destructive/50 bg-destructive/10 p-3"
						>
							<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-destructive" />
							<div class="text-xs text-destructive">
								<p class="font-medium">
									Root containers cannot bind-mount host paths. Use named volumes instead.
								</p>
								<ul class="mt-1 list-disc pl-4 font-mono">
									{#each bindMountVolumes as v}
										<li>{v}</li>
									{/each}
								</ul>
							</div>
						</div>
					{/if}
				</div>
			{/if}
		</div>
		<Dialog.Footer>
			<Button
				variant="outline"
				onclick={() => (createDialogOpen = false)}
				disabled={createLoading}
			>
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

<!-- Edit Container Dialog -->
<Dialog.Root bind:open={editDialogOpen}>
	<Dialog.Content class="sm:max-w-[550px] max-h-[90vh] overflow-y-auto">
		<Dialog.Header>
			<Dialog.Title>Edit Container Settings</Dialog.Title>
			<Dialog.Description>
				{#if editContainer}
					Update settings for "{editContainer.name}". Rebuild the container to apply changes.
				{/if}
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="grid grid-cols-3 gap-4">
				<div class="grid gap-2">
					<Label for="e-port">Container Port</Label>
					<Input
						id="e-port"
						type="number"
						bind:value={editContainerPort}
						disabled={editLoading}
					/>
				</div>
				<div class="grid gap-2">
					<Label for="e-mem">Memory (MB)</Label>
					<Input
						id="e-mem"
						type="number"
						bind:value={editMemoryLimit}
						disabled={editLoading}
					/>
				</div>
				<div class="grid gap-2">
					<Label for="e-cpu">CPU (%)</Label>
					<Input
						id="e-cpu"
						type="number"
						bind:value={editCpuLimit}
						disabled={editLoading}
					/>
				</div>
			</div>
			<div class="grid gap-2">
				<Label for="e-restart">Restart Policy</Label>
				<Select.Root
					type="single"
					value={editRestartPolicy}
					onValueChange={(v) => {
						if (v) editRestartPolicy = v;
					}}
				>
					<Select.Trigger id="e-restart" class="w-full" disabled={editLoading}>
						<span>{editRestartPolicy}</span>
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="unless-stopped">unless-stopped</Select.Item>
						<Select.Item value="always">always</Select.Item>
						<Select.Item value="on-failure">on-failure</Select.Item>
						<Select.Item value="no">no</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>

			<!-- Environment Variables -->
			<div class="grid gap-2">
				<div class="flex items-center justify-between">
					<Label>Environment Variables</Label>
					<Button variant="outline" size="sm" onclick={addEditEnvVar} disabled={editLoading}>
						<Plus class="mr-1 h-3 w-3" />
						Add
					</Button>
				</div>
				{#each editEnvVarKeys as _, i}
					<div class="flex items-center gap-2">
						<Input
							placeholder="KEY"
							bind:value={editEnvVarKeys[i]}
							class="font-mono text-sm"
							disabled={editLoading}
						/>
						<span class="text-muted-foreground">=</span>
						<Input
							placeholder="value"
							bind:value={editEnvVarValues[i]}
							class="font-mono text-sm"
							disabled={editLoading}
						/>
						<Button
							variant="ghost"
							size="icon"
							class="h-8 w-8 shrink-0"
							onclick={() => removeEditEnvVar(i)}
							disabled={editLoading}
						>
							<X class="h-3.5 w-3.5" />
						</Button>
					</div>
				{/each}
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (editDialogOpen = false)} disabled={editLoading}>
				Cancel
			</Button>
			<Button onclick={handleEdit} disabled={editLoading}>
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

<!-- Logs Viewer Dialog -->
<Dialog.Root bind:open={logsDialogOpen}>
	<Dialog.Content class="sm:max-w-[750px]">
		<Dialog.Header>
			<Dialog.Title>Container Logs</Dialog.Title>
			<Dialog.Description>
				{#if logsContainer}
					Logs for "{logsContainer.name}"
				{/if}
			</Dialog.Description>
		</Dialog.Header>
		<div class="py-4 space-y-3">
			<div class="flex items-center gap-2">
				<Label for="log-lines" class="shrink-0">Lines:</Label>
				<Select.Root
					type="single"
					value={logsLines}
					onValueChange={(v) => {
						if (v) logsLines = v;
					}}
				>
					<Select.Trigger id="log-lines" class="w-[100px]">
						<span>{logsLines}</span>
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="50">50</Select.Item>
						<Select.Item value="100">100</Select.Item>
						<Select.Item value="200">200</Select.Item>
						<Select.Item value="500">500</Select.Item>
						<Select.Item value="1000">1000</Select.Item>
					</Select.Content>
				</Select.Root>
				<Button variant="outline" size="sm" onclick={refreshLogs} disabled={logsLoading}>
					{#if logsLoading}
						<Loader2 class="mr-1 h-3 w-3 animate-spin" />
					{:else}
						<RotateCw class="mr-1 h-3 w-3" />
					{/if}
					Refresh
				</Button>
			</div>
			{#if logsLoading && !logsContent}
				<div class="flex items-center justify-center py-12">
					<Loader2 class="h-6 w-6 animate-spin text-muted-foreground" />
				</div>
			{:else}
				<div class="max-h-[400px] overflow-auto rounded-md border bg-muted/50 p-4">
					<pre
						class="whitespace-pre-wrap [overflow-wrap:anywhere] font-mono text-xs leading-relaxed text-muted-foreground"
					>{logsContent || 'No logs available.'}</pre>
				</div>
			{/if}
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (logsDialogOpen = false)}>Close</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Stats Dialog -->
<Dialog.Root bind:open={statsDialogOpen}>
	<Dialog.Content class="sm:max-w-[500px]">
		<Dialog.Header>
			<Dialog.Title>Container Stats</Dialog.Title>
			<Dialog.Description>
				{#if statsContainer}
					Live resource usage for "{statsContainer.name}"
				{/if}
			</Dialog.Description>
		</Dialog.Header>
		<div class="py-4">
			{#if statsLoading && !containerStats}
				<div class="flex items-center justify-center py-12">
					<Loader2 class="h-6 w-6 animate-spin text-muted-foreground" />
				</div>
			{:else if containerStats}
				<div class="grid grid-cols-2 gap-4">
					<Card.Root>
						<Card.Content class="pt-4">
							<div class="text-sm text-muted-foreground">CPU Usage</div>
							<div class="text-2xl font-bold">{containerStats.cpu_pct.toFixed(2)}%</div>
						</Card.Content>
					</Card.Root>
					<Card.Root>
						<Card.Content class="pt-4">
							<div class="text-sm text-muted-foreground">Memory Usage</div>
							<div class="text-2xl font-bold">
								{containerStats.memory_usage_mb.toFixed(1)} MB
							</div>
							<div class="text-xs text-muted-foreground">
								of {containerStats.memory_limit_mb.toFixed(0)} MB
							</div>
						</Card.Content>
					</Card.Root>
					<Card.Root>
						<Card.Content class="pt-4">
							<div class="text-sm text-muted-foreground">Network RX</div>
							<div class="text-2xl font-bold">
								{formatBytes(containerStats.network_rx_bytes)}
							</div>
						</Card.Content>
					</Card.Root>
					<Card.Root>
						<Card.Content class="pt-4">
							<div class="text-sm text-muted-foreground">Network TX</div>
							<div class="text-2xl font-bold">
								{formatBytes(containerStats.network_tx_bytes)}
							</div>
						</Card.Content>
					</Card.Root>
				</div>
			{:else}
				<p class="text-sm text-muted-foreground text-center py-8">
					Unable to retrieve stats. Container may not be running.
				</p>
			{/if}
		</div>
		<Dialog.Footer>
			{#if containerStats}
				<Button variant="outline" size="sm" onclick={refreshStats} disabled={statsLoading}>
					{#if statsLoading}
						<Loader2 class="mr-1 h-3 w-3 animate-spin" />
					{:else}
						<RotateCw class="mr-1 h-3 w-3" />
					{/if}
					Refresh
				</Button>
			{/if}
			<Button variant="outline" onclick={() => (statsDialogOpen = false)}>Close</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Deploy History Dialog -->
<Dialog.Root bind:open={deployDialogOpen}>
	<Dialog.Content class="sm:max-w-[750px] max-h-[90vh] overflow-y-auto">
		<Dialog.Header>
			<Dialog.Title>Deploy History</Dialog.Title>
			<Dialog.Description>
				{#if deployContainer}
					Build and deploy events for "{deployContainer.name}"
				{/if}
			</Dialog.Description>
		</Dialog.Header>
		<div class="py-4">
			{#if deployLoading}
				<div class="flex items-center justify-center py-12">
					<Loader2 class="h-6 w-6 animate-spin text-muted-foreground" />
				</div>
			{:else if deployEvents.length === 0}
				<p class="text-sm text-muted-foreground text-center py-8">
					No deploy events yet.
				</p>
			{:else}
				<div class="space-y-2">
					{#each deployEvents as event (event.id)}
						{@const badge = deployStatusBadge(event.status)}
						<div class="rounded-md border">
							<button
								class="w-full flex items-center justify-between p-3 text-left hover:bg-muted/50 transition-colors"
								onclick={() => toggleEventLog(event.id)}
							>
								<div class="flex items-center gap-3">
									<Badge
										variant={event.status === 'failed' ? 'destructive' : 'default'}
										class={badge.class}
									>
										{badge.label}
									</Badge>
									<span class="text-sm text-muted-foreground">
										{event.trigger}
									</span>
									{#if event.commit_hash}
										<span class="font-mono text-xs text-muted-foreground">
											{event.commit_hash.slice(0, 7)}
										</span>
									{/if}
								</div>
								<div class="flex items-center gap-2 text-xs text-muted-foreground">
									{#if event.started_at}
										{relativeTime(event.started_at)}
									{/if}
									{#if event.started_at && event.completed_at}
										{@const duration = Math.round((new Date(event.completed_at).getTime() - new Date(event.started_at).getTime()) / 1000)}
										<span>({duration}s)</span>
									{/if}
								</div>
							</button>
							{#if expandedEventId === event.id}
								<div class="border-t">
									{#if event.commit_message}
										<div class="px-3 py-2 text-sm text-muted-foreground border-b bg-muted/30">
											{event.commit_message}
										</div>
									{/if}
									<div class="max-h-[300px] overflow-auto bg-zinc-950 p-4">
										<pre class="whitespace-pre-wrap [overflow-wrap:anywhere] font-mono text-xs leading-relaxed text-zinc-300">{event.log || 'No log available.'}</pre>
									</div>
								</div>
							{/if}
						</div>
					{/each}
				</div>
			{/if}
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (deployDialogOpen = false)}>Close</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Webhook Info Dialog -->
<Dialog.Root bind:open={webhookDialogOpen}>
	<Dialog.Content class="sm:max-w-[600px]">
		<Dialog.Header>
			<Dialog.Title>Webhook Setup</Dialog.Title>
			<Dialog.Description>
				{#if webhookContainer}
					Configure your Git provider to auto-deploy "{webhookContainer.name}" on push.
				{/if}
			</Dialog.Description>
		</Dialog.Header>
		<div class="py-4 space-y-4">
			{#if webhookLoading}
				<div class="flex items-center justify-center py-12">
					<Loader2 class="h-6 w-6 animate-spin text-muted-foreground" />
				</div>
			{:else if webhookInfo}
				<div class="grid gap-3">
					<div>
						<Label class="text-xs text-muted-foreground">Payload URL</Label>
						<div class="mt-1 flex items-center gap-2">
							<Input
								value="{window.location.origin}{webhookInfo.webhook_url}"
								readonly
								class="font-mono text-xs"
							/>
							<Button
								variant="outline"
								size="sm"
								onclick={() => {
									navigator.clipboard.writeText(`${window.location.origin}${webhookInfo?.webhook_url ?? ''}`);
									toast.success('Webhook URL copied');
								}}
							>
								Copy
							</Button>
						</div>
					</div>
					<div>
						<Label class="text-xs text-muted-foreground">Webhook Secret</Label>
						<div class="mt-1 flex items-center gap-2">
							<Input
								value={webhookInfo.webhook_secret}
								readonly
								class="font-mono text-xs"
							/>
							<Button
								variant="outline"
								size="sm"
								onclick={() => {
									navigator.clipboard.writeText(webhookInfo?.webhook_secret ?? '');
									toast.success('Webhook secret copied');
								}}
							>
								Copy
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
									Older form that carries the secret in the path. Prefer the payload URL above
									with the secret set as a webhook secret.
								</p>
								<div class="flex items-center gap-2">
									<Input
										value="{window.location.origin}{webhookInfo.legacy_webhook_url}"
										readonly
										class="font-mono text-xs"
									/>
									<Button
										variant="outline"
										size="sm"
										onclick={() => {
											navigator.clipboard.writeText(
												`${window.location.origin}${webhookInfo?.legacy_webhook_url ?? ''}`
											);
											toast.success('Legacy webhook URL copied');
										}}
									>
										Copy
									</Button>
								</div>
							</Collapsible.Content>
						</Collapsible.Root>
					{/if}
					<div class="flex items-center gap-4 text-sm text-muted-foreground">
						<span>Auto-deploy: <strong class={webhookInfo.deploy_on_push ? 'text-emerald-600 dark:text-emerald-400' : 'text-muted-foreground'}>{webhookInfo.deploy_on_push ? 'Enabled' : 'Disabled'}</strong></span>
						<span>Branch: <strong>{webhookInfo.git_branch}</strong></span>
					</div>
				</div>

				<div class="rounded-md border bg-muted/30 p-4 space-y-3">
					<h4 class="font-medium text-sm">Setup Instructions</h4>
					<div class="text-xs text-muted-foreground space-y-2">
						<p><strong>GitHub:</strong></p>
						<ol class="list-decimal pl-4 space-y-1">
							<li>Go to your repository Settings &rarr; Webhooks &rarr; Add webhook</li>
							<li>Set Payload URL to the webhook URL above</li>
							<li>Set Content type to <code class="bg-muted px-1 rounded">application/json</code></li>
							<li>Set Secret to the webhook secret above</li>
							<li>Select "Just the push event" and save</li>
						</ol>
						<p class="mt-3"><strong>GitLab:</strong></p>
						<ol class="list-decimal pl-4 space-y-1">
							<li>Go to your project Settings &rarr; Webhooks</li>
							<li>Set URL to the webhook URL above</li>
							<li>Set Secret token to the webhook secret above</li>
							<li>Check "Push events" and save</li>
						</ol>
					</div>
				</div>
			{:else}
				<p class="text-sm text-muted-foreground text-center py-8">
					Unable to load webhook info.
				</p>
			{/if}
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (webhookDialogOpen = false)}>Close</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Delete Container Confirmation Dialog -->
<AlertDialog.Root bind:open={deleteDialogOpen}>
	<AlertDialog.Content>
		<AlertDialog.Header>
			<AlertDialog.Title>Delete Container</AlertDialog.Title>
			<AlertDialog.Description>
				Are you sure you want to delete "{containerToDelete?.name ?? ''}"? This will
				force-remove the Docker container. This action cannot be undone.
			</AlertDialog.Description>
		</AlertDialog.Header>

		<div class="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/5 p-3">
			<Checkbox
				id="delete-remove-volumes"
				checked={deleteRemoveVolumes}
				onCheckedChange={(checked) => (deleteRemoveVolumes = checked === true)}
				disabled={deleting}
				class="mt-0.5"
			/>
			<div class="grid gap-1">
				<Label for="delete-remove-volumes" class="text-sm font-normal">
					Also remove this container's named volumes (data will be lost)
				</Label>
				<p class="text-xs text-muted-foreground">
					Volumes still mounted by another container are kept regardless.
				</p>
			</div>
		</div>

		<AlertDialog.Footer>
			<AlertDialog.Cancel disabled={deleting}>Cancel</AlertDialog.Cancel>
			<Button variant="destructive" onclick={handleDelete} disabled={deleting}>
				{#if deleting}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{/if}
				Delete
			</Button>
		</AlertDialog.Footer>
	</AlertDialog.Content>
</AlertDialog.Root>

<!-- Delete Volume Confirmation Dialog -->
<AlertDialog.Root bind:open={volumeDeleteDialogOpen}>
	<AlertDialog.Content>
		<AlertDialog.Header>
			<AlertDialog.Title>Delete Volume</AlertDialog.Title>
			<AlertDialog.Description>
				Delete the named volume "{volumeToDelete?.short_name ?? ''}"? Everything stored in it
				is lost permanently. This action cannot be undone.
			</AlertDialog.Description>
		</AlertDialog.Header>

		{#if volumeDeleteError}
			<div
				class="flex items-start gap-2 rounded-md border border-destructive/50 bg-destructive/10 p-3 text-sm text-destructive"
			>
				<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
				<span>{volumeDeleteError}</span>
			</div>
		{/if}

		<AlertDialog.Footer>
			<AlertDialog.Cancel disabled={volumeDeleting}>Cancel</AlertDialog.Cancel>
			<Button variant="destructive" onclick={handleDeleteVolume} disabled={volumeDeleting}>
				{#if volumeDeleting}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{/if}
				Delete
			</Button>
		</AlertDialog.Footer>
	</AlertDialog.Content>
</AlertDialog.Root>
