<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		Zap,
		Loader2,
		Globe,
		Play,
		Terminal as TerminalIcon,
		Package,
		FolderOpen
	} from '@lucide/svelte';
	import { domainsApi } from '$lib/api/domains';
	import { phpToolsApi } from '$lib/api/php-tools';
	import type { Domain, PhpToolsCheckResponse } from '$lib/types';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Select from '$lib/components/ui/select';

	// ── State ──────────────────────────────────────────────────────────
	let domains: Domain[] = $state([]);
	let loadingDomains = $state(true);
	let loadingCheck = $state(false);
	let toolsCheck: PhpToolsCheckResponse | null = $state(null);

	let selectedDomainId: string = $state('');

	// Composer
	let composerLoading = $state(false);
	let composerOutput = $state('');
	let packageInput = $state('');

	// Artisan
	let artisanLoading = $state(false);
	let artisanOutput = $state('');
	let customArtisanCmd = $state('');

	// Document root
	let docrootLoading = $state(false);
	let selectedDocroot = $state('');
	let customDocroot = $state('');

	// ── Derived ────────────────────────────────────────────────────────
	let selectedDomain = $derived(domains.find((d) => d.id === selectedDomainId) ?? null);

	// ── Quick action commands ──────────────────────────────────────────
	const composerQuickCommands = [
		{ label: 'Install Dependencies', cmd: 'install' },
		{ label: 'Update Dependencies', cmd: 'update' },
		{ label: 'Dump Autoload', cmd: 'dump-autoload' }
	];

	const artisanQuickCommands = [
		{ label: 'cache:clear', cmd: 'cache:clear' },
		{ label: 'config:cache', cmd: 'config:cache' },
		{ label: 'config:clear', cmd: 'config:clear' },
		{ label: 'route:cache', cmd: 'route:cache' },
		{ label: 'route:clear', cmd: 'route:clear' },
		{ label: 'view:cache', cmd: 'view:cache' },
		{ label: 'view:clear', cmd: 'view:clear' },
		{ label: 'optimize', cmd: 'optimize' },
		{ label: 'optimize:clear', cmd: 'optimize:clear' },
		{ label: 'migrate', cmd: 'migrate' },
		{ label: 'migrate:status', cmd: 'migrate:status' },
		{ label: 'storage:link', cmd: 'storage:link' },
		{ label: 'key:generate', cmd: 'key:generate' },
		{ label: 'queue:restart', cmd: 'queue:restart' },
		{ label: 'schedule:list', cmd: 'schedule:list' }
	];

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

	async function checkTools(clearOutput = true) {
		if (!selectedDomainId) {
			toolsCheck = null;
			return;
		}
		loadingCheck = true;
		if (clearOutput) {
			composerOutput = '';
			artisanOutput = '';
		}
		try {
			toolsCheck = await phpToolsApi.check(selectedDomainId);
			// Pre-select current docroot display
			selectedDocroot = '';
			customDocroot = '';
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to check PHP tools');
			toolsCheck = null;
		} finally {
			loadingCheck = false;
		}
	}

	onMount(() => {
		loadDomains();
	});

	$effect(() => {
		if (selectedDomainId) {
			untrack(() => checkTools());
		} else {
			toolsCheck = null;
		}
	});

	// ── Composer commands ──────────────────────────────────────────────
	async function runComposer(command: string) {
		if (!selectedDomainId) return;
		composerLoading = true;
		composerOutput = '';
		try {
			const res = await phpToolsApi.runComposer(selectedDomainId, command);
			composerOutput = res.output;
			toast.success(`composer ${command} completed`);
			// Refresh tools check in case vendor/ was created (preserve output)
			checkTools(false);
		} catch (err) {
			composerOutput = err instanceof Error ? err.message : 'Command failed';
			toast.error(err instanceof Error ? err.message : 'Composer command failed');
		} finally {
			composerLoading = false;
		}
	}

	async function handleRequire() {
		const pkg = packageInput.trim();
		if (!pkg) return;
		await runComposer(`require ${pkg}`);
		packageInput = '';
	}

	async function handleRemove() {
		const pkg = packageInput.trim();
		if (!pkg) return;
		await runComposer(`remove ${pkg}`);
		packageInput = '';
	}

	// ── Artisan commands ──────────────────────────────────────────────
	async function runArtisan(command: string) {
		if (!selectedDomainId) return;
		artisanLoading = true;
		artisanOutput = '';
		try {
			const res = await phpToolsApi.runArtisan(selectedDomainId, command);
			artisanOutput = res.output;
			toast.success(`artisan ${command} completed`);
		} catch (err) {
			artisanOutput = err instanceof Error ? err.message : 'Command failed';
			toast.error(err instanceof Error ? err.message : 'Artisan command failed');
		} finally {
			artisanLoading = false;
		}
	}

	async function handleCustomArtisan() {
		if (!customArtisanCmd.trim()) return;
		await runArtisan(customArtisanCmd.trim());
		customArtisanCmd = '';
	}

	// ── Document root ─────────────────────────────────────────────────
	async function applyDocroot() {
		const target = selectedDocroot === '__custom__' ? customDocroot.trim() : selectedDocroot;
		if (!target || !selectedDomainId) return;
		docrootLoading = true;
		try {
			const res = await phpToolsApi.updateDocRoot(selectedDomainId, target);
			toast.success(res.output);
			await checkTools(false);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update document root');
		} finally {
			docrootLoading = false;
		}
	}

	function resetDocroot() {
		if (!selectedDomainId) return;
		docrootLoading = true;
		phpToolsApi
			.updateDocRoot(selectedDomainId, '')
			.then((res) => {
				toast.success(res.output);
				checkTools(false);
			})
			.catch((err) => {
				toast.error(err instanceof Error ? err.message : 'Failed to reset document root');
			})
			.finally(() => {
				docrootLoading = false;
			});
	}
</script>

<svelte:head>
	<title>PHP Tools - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<!-- Header -->
	<PageHeader
		title="PHP Tools"
		description="Composer, Artisan and document root management for any PHP project."
	/>

	{#if loadingDomains}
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
					composerOutput = '';
					artisanOutput = '';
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
			<EmptyState
				icon={Zap}
				title="Select a domain"
				description="Choose a domain to manage PHP tools."
			/>
		{:else if loadingCheck}
			<div class="space-y-4">
				<Skeleton class="h-12 w-full" />
				<Skeleton class="h-12 w-full" />
				<Skeleton class="h-12 w-full" />
			</div>
		{:else if toolsCheck}
			<!-- Status badges -->
			<div class="flex flex-wrap gap-2">
				{#if toolsCheck.has_composer_json}
					<Badge
						variant="default"
						class="bg-emerald-500/15 text-emerald-600 hover:bg-emerald-500/20 dark:text-emerald-400"
					>
						composer.json
					</Badge>
				{/if}
				{#if toolsCheck.has_composer_lock}
					<Badge
						variant="default"
						class="bg-emerald-500/15 text-emerald-600 hover:bg-emerald-500/20 dark:text-emerald-400"
					>
						composer.lock
					</Badge>
				{/if}
				{#if toolsCheck.has_vendor}
					<Badge
						variant="default"
						class="bg-emerald-500/15 text-emerald-600 hover:bg-emerald-500/20 dark:text-emerald-400"
					>
						vendor/
					</Badge>
				{:else if toolsCheck.has_composer_json}
					<Badge variant="secondary">vendor/ missing</Badge>
				{/if}
				{#if toolsCheck.has_artisan}
					<Badge
						variant="default"
						class="bg-blue-500/15 text-blue-600 hover:bg-blue-500/20 dark:text-blue-400"
					>
						artisan
					</Badge>
				{/if}
			</div>

			<!-- Document Root card -->
			<Card.Root>
				<Card.Header>
					<Card.Title class="flex items-center gap-2">
						<FolderOpen class="h-5 w-5" />
						Document Root
					</Card.Title>
					<Card.Description>
						Current: <code class="rounded bg-muted px-1 py-0.5 font-mono text-xs"
							>{toolsCheck.document_root ?? 'Not set'}</code
						>
					</Card.Description>
				</Card.Header>
				<Card.Content class="space-y-3">
					{#if toolsCheck.suggested_docroots.length > 0}
						<div class="flex items-center gap-2">
							<Select.Root
								type="single"
								value={selectedDocroot}
								onValueChange={(v) => {
									if (v) selectedDocroot = v;
								}}
							>
								<Select.Trigger class="w-[250px]">
									<span>
										{#if selectedDocroot === '__custom__'}
											Custom...
										{:else if selectedDocroot}
											{selectedDocroot}
										{:else}
											Select subdirectory...
										{/if}
									</span>
								</Select.Trigger>
								<Select.Content>
									{#each toolsCheck.suggested_docroots as subdir}
										<Select.Item value={subdir.replace(/\/$/, '')}
											>{subdir}</Select.Item
										>
									{/each}
									<Select.Item value="__custom__">Custom...</Select.Item>
								</Select.Content>
							</Select.Root>

							{#if selectedDocroot === '__custom__'}
								<Input
									placeholder="e.g. public_html"
									bind:value={customDocroot}
									class="w-[200px]"
								/>
							{/if}

							<Button
								size="sm"
								disabled={docrootLoading ||
									(!selectedDocroot && !customDocroot.trim()) ||
									(selectedDocroot === '__custom__' && !customDocroot.trim())}
								onclick={applyDocroot}
							>
								{#if docrootLoading}
									<Loader2 class="mr-2 h-4 w-4 animate-spin" />
									Applying...
								{:else}
									Apply
								{/if}
							</Button>
							<Button
								variant="outline"
								size="sm"
								disabled={docrootLoading}
								onclick={resetDocroot}
							>
								Reset to base
							</Button>
						</div>
					{:else}
						<p class="text-sm text-muted-foreground">
							No common framework subdirectories detected (public/, web/, html/).
						</p>
						<div class="flex items-center gap-2">
							<Input
								placeholder="Subdirectory name, e.g. public"
								bind:value={customDocroot}
								class="w-[250px]"
							/>
							<Button
								size="sm"
								disabled={docrootLoading || !customDocroot.trim()}
								onclick={() => {
									selectedDocroot = '__custom__';
									applyDocroot();
								}}
							>
								{#if docrootLoading}
									<Loader2 class="mr-2 h-4 w-4 animate-spin" />
									Applying...
								{:else}
									Apply
								{/if}
							</Button>
						</div>
					{/if}
				</Card.Content>
			</Card.Root>

			<!-- Composer card -->
			{#if toolsCheck.has_composer_json}
				<Card.Root>
					<Card.Header>
						<Card.Title class="flex items-center gap-2">
							<Package class="h-5 w-5" />
							Composer
						</Card.Title>
						<Card.Description>
							Run Composer commands on {selectedDomain?.domain ?? ''}.
							{#if !toolsCheck.has_vendor}
								<span class="text-yellow-600 dark:text-yellow-400">
									Dependencies not installed — run "Install Dependencies" first.
								</span>
							{/if}
						</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-4">
						<!-- Quick action buttons -->
						<div class="flex flex-wrap gap-2">
							{#each composerQuickCommands as qc}
								<Button
									variant="outline"
									size="sm"
									disabled={composerLoading}
									onclick={() => runComposer(qc.cmd)}
								>
									{qc.label}
								</Button>
							{/each}
						</div>

						<!-- Package require/remove -->
						<div class="flex items-center gap-2">
							<code class="text-sm text-muted-foreground">composer</code>
							<Input
								placeholder="vendor/package (e.g. laravel/sanctum)"
								bind:value={packageInput}
								disabled={composerLoading}
								class="flex-1"
								onkeydown={(e) => {
									if (e.key === 'Enter') handleRequire();
								}}
							/>
							<Button
								variant="outline"
								size="sm"
								disabled={composerLoading || !packageInput.trim()}
								onclick={handleRequire}
							>
								Require
							</Button>
							<Button
								variant="outline"
								size="sm"
								disabled={composerLoading || !packageInput.trim()}
								onclick={handleRemove}
							>
								Remove
							</Button>
						</div>

						<!-- Output display -->
						{#if composerLoading}
							<div class="flex items-center gap-2 text-sm text-muted-foreground">
								<Loader2 class="h-4 w-4 animate-spin" />
								Running Composer...
							</div>
						{/if}
						{#if composerOutput}
							<div class="rounded-md border bg-muted/30 p-4">
								<pre
									class="max-h-80 overflow-auto whitespace-pre-wrap break-words text-sm font-mono">{composerOutput}</pre>
							</div>
						{/if}
					</Card.Content>
				</Card.Root>
			{/if}

			<!-- Artisan card -->
			{#if toolsCheck.has_artisan}
				<Card.Root>
					<Card.Header>
						<Card.Title class="flex items-center gap-2">
							<TerminalIcon class="h-5 w-5" />
							Artisan Commands
						</Card.Title>
						<Card.Description>
							Run artisan commands on {selectedDomain?.domain ?? ''}.
						</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-4">
						<!-- Quick action buttons -->
						<div class="flex flex-wrap gap-2">
							{#each artisanQuickCommands as qc}
								<Button
									variant="outline"
									size="sm"
									disabled={artisanLoading}
									onclick={() => runArtisan(qc.cmd)}
								>
									{qc.label}
								</Button>
							{/each}
						</div>

						<!-- Custom command input -->
						<div class="flex items-center gap-2">
							<code class="text-sm text-muted-foreground">php artisan</code>
							<Input
								placeholder="e.g. cache:clear"
								bind:value={customArtisanCmd}
								disabled={artisanLoading}
								class="flex-1"
								onkeydown={(e) => {
									if (e.key === 'Enter') handleCustomArtisan();
								}}
							/>
							<Button
								size="sm"
								disabled={artisanLoading || !customArtisanCmd.trim()}
								onclick={handleCustomArtisan}
							>
								{#if artisanLoading}
									<Loader2 class="mr-2 h-4 w-4 animate-spin" />
									Running...
								{:else}
									<Play class="mr-2 h-4 w-4" />
									Run
								{/if}
							</Button>
						</div>

						<!-- Output display -->
						{#if artisanOutput}
							<div class="rounded-md border bg-muted/30 p-4">
								<pre
									class="max-h-80 overflow-auto whitespace-pre-wrap break-words text-sm font-mono">{artisanOutput}</pre>
							</div>
						{/if}
					</Card.Content>
				</Card.Root>
			{/if}

			<!-- Empty state when no PHP tools detected -->
			{#if !toolsCheck.has_composer_json && !toolsCheck.has_artisan}
				<EmptyState
					icon={Zap}
					title="No PHP project detected"
					description="Upload a PHP project (with composer.json) to this domain's directory via the Files manager, then come back here to run Composer and manage the document root."
				/>
			{/if}
		{/if}
	{/if}
</div>
