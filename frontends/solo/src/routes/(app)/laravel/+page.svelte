<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		Hexagon,
		Loader2,
		Trash2,
		Globe,
		Play,
		Terminal as TerminalIcon
	} from '@lucide/svelte';
	import { domainsApi } from '$lib/api/domains';
	import { laravelApi } from '$lib/api/laravel';
	import type { Domain, LaravelInstall } from '$lib/types';
	import { relativeTime } from '$lib/utils/format';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Select from '$lib/components/ui/select';

	// ── State ──────────────────────────────────────────────────────────
	let domains: Domain[] = $state([]);
	let installs: LaravelInstall[] = $state([]);
	let loadingDomains = $state(true);
	let loadingInstalls = $state(false);

	let selectedDomainId: string = $state('');

	// Install dialog
	let installDialogOpen = $state(false);
	let installLoading = $state(false);

	// Delete dialog
	let deleteDialogOpen = $state(false);
	let installToDelete: LaravelInstall | null = $state(null);

	// Artisan panel
	let selectedInstall: LaravelInstall | null = $state(null);
	let artisanLoading = $state(false);
	let artisanOutput = $state('');
	let customArtisanCmd = $state('');

	// ── Derived ────────────────────────────────────────────────────────
	let selectedDomain = $derived(domains.find((d) => d.id === selectedDomainId) ?? null);

	// ── Quick action commands ──────────────────────────────────────────
	const quickCommands = [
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
		{ label: 'storage:link', cmd: 'storage:link' }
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

	async function loadInstalls() {
		if (!selectedDomainId) {
			installs = [];
			return;
		}
		loadingInstalls = true;
		try {
			installs = await laravelApi.listInstalls(selectedDomainId);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load Laravel installations');
		} finally {
			loadingInstalls = false;
		}
	}

	onMount(() => {
		loadDomains();
	});

	$effect(() => {
		if (selectedDomainId) {
			untrack(() => loadInstalls());
		} else {
			installs = [];
		}
	});

	// ── Install Laravel ────────────────────────────────────────────────
	async function handleInstall() {
		if (!selectedDomainId) return;

		installLoading = true;
		try {
			await laravelApi.install(selectedDomainId, {});
			toast.success('Laravel installed successfully');
			installDialogOpen = false;
			await loadInstalls();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to install Laravel');
		} finally {
			installLoading = false;
		}
	}

	// ── Delete Install ─────────────────────────────────────────────────
	function openDeleteDialog(install: LaravelInstall) {
		installToDelete = install;
		deleteDialogOpen = true;
	}

	async function handleDelete() {
		if (!installToDelete || !selectedDomainId) return;

		try {
			const deletedId = installToDelete.id;
			await laravelApi.deleteInstall(selectedDomainId, deletedId);
			toast.success('Laravel installation deleted');
			installToDelete = null;
			if (selectedInstall?.id === deletedId) {
				selectedInstall = null;
				artisanOutput = '';
			}
			loadInstalls().catch(() => {
				toast.error('Failed to refresh installations');
			});
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete Laravel installation');
			throw err;
		}
	}

	// ── Artisan Commands ───────────────────────────────────────────────
	async function runArtisan(command: string) {
		if (!selectedInstall || !selectedDomainId) return;

		artisanLoading = true;
		artisanOutput = '';
		try {
			const res = await laravelApi.runArtisan(selectedDomainId, selectedInstall.id, command);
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
	}
</script>

<svelte:head>
	<title>Laravel - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<!-- Header -->
	<PageHeader title="Laravel" description="One-click Laravel installer and management." />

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
					selectedInstall = null;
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
				icon={Hexagon}
				title="Select a domain"
				description="Choose a domain to manage Laravel installations."
			/>
		{:else if loadingInstalls}
			<div class="space-y-4">
				<Skeleton class="h-12 w-full" />
				<Skeleton class="h-12 w-full" />
				<Skeleton class="h-12 w-full" />
			</div>
		{:else if installs.length === 0}
			<EmptyState
				icon={Hexagon}
				title="No Laravel installations"
				description="Install Laravel to get started."
			>
				{#snippet actions()}
					<Button onclick={() => (installDialogOpen = true)}>
						<Hexagon class="mr-2 h-4 w-4" />
						Install Laravel
					</Button>
				{/snippet}
			</EmptyState>
		{:else}
			<!-- Installs table -->
			<Card.Root>
				<Card.Header>
					<Card.Title>Laravel Installations</Card.Title>
					<Card.Description>
						Laravel installations on {selectedDomain?.domain ?? ''}.
					</Card.Description>
				</Card.Header>
				<Card.Content>
					<div class="rounded-md border overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Domain</Table.Head>
									<Table.Head>Version</Table.Head>
									<Table.Head>Status</Table.Head>
									<Table.Head>DB Name</Table.Head>
									<Table.Head>Installed</Table.Head>
									<Table.Head class="w-[120px]">Actions</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each installs as install (install.id)}
									<Table.Row
										class={selectedInstall?.id === install.id
											? 'bg-muted/50'
											: ''}
									>
										<Table.Cell class="font-mono text-sm">
											{selectedDomain?.domain ?? '---'}
										</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground">
											{install.version ?? '---'}
										</Table.Cell>
										<Table.Cell>
											{#if install.status === 'active'}
												<Badge
													variant="default"
													class="bg-emerald-500/15 text-emerald-600 hover:bg-emerald-500/20 dark:text-emerald-400"
												>
													Active
												</Badge>
											{:else}
												<Badge variant="secondary">
													{install.status ?? 'Unknown'}
												</Badge>
											{/if}
										</Table.Cell>
										<Table.Cell class="font-mono text-sm text-muted-foreground">
											{install.db_name ?? '---'}
										</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground">
											{relativeTime(install.installed_at)}
										</Table.Cell>
										<Table.Cell>
											<div class="flex items-center gap-1">
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													title="Artisan Commands"
													onclick={() => {
														selectedInstall =
															selectedInstall?.id === install.id
																? null
																: install;
														artisanOutput = '';
													}}
												>
													<TerminalIcon class="h-3.5 w-3.5" />
													<span class="sr-only">Artisan commands</span>
												</Button>
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8 text-destructive hover:text-destructive"
													title="Delete"
													onclick={() => openDeleteDialog(install)}
												>
													<Trash2 class="h-3.5 w-3.5" />
													<span class="sr-only">Delete</span>
												</Button>
											</div>
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
					<div class="mt-4">
						<Button onclick={() => (installDialogOpen = true)}>
							<Hexagon class="mr-2 h-4 w-4" />
							Install Laravel
						</Button>
					</div>
				</Card.Content>
			</Card.Root>

			<!-- Artisan Command Panel -->
			{#if selectedInstall}
				<Card.Root>
					<Card.Header>
						<Card.Title class="flex items-center gap-2">
							<TerminalIcon class="h-5 w-5" />
							Artisan Commands
						</Card.Title>
						<Card.Description>
							Run artisan commands on {selectedDomain?.domain ?? ''} (Laravel {selectedInstall.version ?? ''}).
						</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-4">
						<!-- Quick action buttons -->
						<div class="flex flex-wrap gap-2">
							{#each quickCommands as qc}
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
								<pre class="whitespace-pre-wrap break-words text-sm font-mono">{artisanOutput}</pre>
							</div>
						{/if}
					</Card.Content>
				</Card.Root>
			{/if}
		{/if}
	{/if}
</div>

<!-- Install Laravel Dialog -->
<Dialog.Root bind:open={installDialogOpen}>
	<Dialog.Content class="sm:max-w-[475px]">
		<Dialog.Header>
			<Dialog.Title>Install Laravel</Dialog.Title>
			<Dialog.Description>
				Install Laravel on {selectedDomain?.domain ?? ''}.
			</Dialog.Description>
		</Dialog.Header>
		<div class="py-4">
			<div class="rounded-md border border-yellow-500/20 bg-yellow-500/5 p-4 text-sm text-yellow-600 dark:text-yellow-400">
				<p class="font-medium">Important</p>
				<p class="mt-1">
					Laravel will be installed at the domain root. The domain's document root will be set
					to the <code class="rounded bg-muted px-1 py-0.5 font-mono text-xs">public/</code>
					directory. A new MySQL database will be created and configured automatically.
				</p>
			</div>
		</div>
		<Dialog.Footer>
			<Button
				variant="outline"
				onclick={() => (installDialogOpen = false)}
				disabled={installLoading}
			>
				Cancel
			</Button>
			<Button onclick={handleInstall} disabled={installLoading}>
				{#if installLoading}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
					Installing...
				{:else}
					Install Laravel
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Delete Confirmation Dialog -->
<ConfirmDialog
	bind:open={deleteDialogOpen}
	title="Delete Laravel Installation"
	description="Are you sure you want to delete the Laravel installation on &quot;{selectedDomain?.domain ?? ''}&quot;? This will remove the associated MySQL database, revert the document root, and deactivate the installation. Laravel files will remain on disk. This action cannot be undone."
	confirmLabel="Delete"
	onConfirm={handleDelete}
/>
