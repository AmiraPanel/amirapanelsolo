<script lang="ts">
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { toast } from 'svelte-sonner';
	import { Globe, Plus, Lock, ShieldOff, MoreHorizontal, Eye, Trash2 } from '@lucide/svelte';
	import { domainsApi } from '$lib/api/domains';
	import { loadPhpVersionOptions, FALLBACK_PHP_VERSIONS } from '$lib/api/php';
	import type { Domain, CreateDomainRequest } from '$lib/types';
	import { relativeTime } from '$lib/utils/format';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import DomainDeleteDialog from '$lib/components/domains/domain-delete-dialog.svelte';
	import ZonePicker from '$lib/components/cloudflare/zone-picker.svelte';
	import StatusBadge from '$lib/components/common/status-badge.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Select from '$lib/components/ui/select';
	import * as Tabs from '$lib/components/ui/tabs';
	import * as DropdownMenu from '$lib/components/ui/dropdown-menu';

	// ── State ──────────────────────────────────────────────────────────
	let domains: Domain[] = $state([]);
	let loading = $state(true);
	let error = $state('');

	// Filter
	let activeTab = $state('all');

	// Add dialog
	let addDialogOpen = $state(false);
	let addLoading = $state(false);
	let newDomain = $state('');
	let newType = $state('addon');
	let newPhpVersion = $state('8.3');

	// PHP versions actually installed on this server — the backend rejects any
	// other value. FALLBACK is only what the picker shows until the list loads.
	let phpVersionOptions = $state<string[]>([...FALLBACK_PHP_VERSIONS]);
	let defaultPhpVersion = $state('8.3');

	// Delete
	let deleteDialogOpen = $state(false);
	let domainToDelete: Domain | null = $state(null);

	// ── Derived ────────────────────────────────────────────────────────
	let hasMainDomain = $derived(domains.some((d) => d.domain_type === 'main'));

	let filteredDomains = $derived.by(() => {
		if (activeTab === 'all') return domains;
		return domains.filter((d) => d.domain_type === activeTab);
	});

	let tabCounts = $derived.by(() => {
		const counts: Record<string, number> = {
			all: domains.length,
			main: 0,
			addon: 0,
			subdomain: 0,
			alias: 0
		};
		for (const d of domains) {
			if (d.domain_type in counts) {
				counts[d.domain_type]++;
			}
		}
		return counts;
	});

	// ── Data loading ───────────────────────────────────────────────────
	async function loadDomains() {
		loading = true;
		error = '';
		try {
			domains = await domainsApi.listMine();
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to load domains';
			toast.error(error);
		} finally {
			loading = false;
		}
	}

	async function loadPhpVersions() {
		const { versions, defaultVersion } = await loadPhpVersionOptions();
		phpVersionOptions = versions;
		defaultPhpVersion = defaultVersion;
		if (!versions.includes(newPhpVersion)) newPhpVersion = defaultVersion;
	}

	onMount(async () => {
		loadPhpVersions();
		await loadDomains();
		// "Create a domain in this zone" from the Cloudflare page.
		const prefill = new URLSearchParams(window.location.search).get('new');
		if (prefill) {
			openAddDialog();
			newDomain = prefill;
		}
	});

	// ── Add domain ─────────────────────────────────────────────────────
	function resetAddForm() {
		newDomain = '';
		newType = hasMainDomain ? 'addon' : 'main';
		newPhpVersion = phpVersionOptions.includes(defaultPhpVersion)
			? defaultPhpVersion
			: (phpVersionOptions[0] ?? '8.3');
	}

	function openAddDialog() {
		resetAddForm();
		addDialogOpen = true;
	}

	async function handleAddDomain() {
		if (!newDomain.trim()) {
			toast.error('Domain name is required');
			return;
		}

		addLoading = true;
		try {
			const request: CreateDomainRequest = {
				domain: newDomain.trim(),
				domain_type: newType,
				php_version: newPhpVersion
			};
			await domainsApi.create(request);
			toast.success(`Domain "${newDomain.trim()}" created successfully`);
			addDialogOpen = false;
			await loadDomains();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to create domain');
		} finally {
			addLoading = false;
		}
	}

	// ── Delete domain ──────────────────────────────────────────────────
	function openDeleteDialog(domain: Domain) {
		domainToDelete = domain;
		deleteDialogOpen = true;
	}

</script>

<svelte:head>
	<title>{pageTitle('Domains', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<!-- Header -->
	<PageHeader title="Domains" description="Manage your domains">
		{#snippet actions()}
			<Button onclick={openAddDialog}>
				<Plus class="mr-2 h-4 w-4" />
				Add Domain
			</Button>
		{/snippet}
	</PageHeader>

	<!-- Filter Tabs -->
	<Tabs.Root bind:value={activeTab}>
		<Tabs.List>
			<Tabs.Trigger value="all">All ({tabCounts.all})</Tabs.Trigger>
			<Tabs.Trigger value="main">Main ({tabCounts.main})</Tabs.Trigger>
			<Tabs.Trigger value="addon">Addon ({tabCounts.addon})</Tabs.Trigger>
			<Tabs.Trigger value="subdomain">Subdomain ({tabCounts.subdomain})</Tabs.Trigger>
			<Tabs.Trigger value="alias">Alias ({tabCounts.alias})</Tabs.Trigger>
		</Tabs.List>
	</Tabs.Root>

	<!-- Content -->
	{#if loading}
		<!-- Loading skeleton -->
		<div class="space-y-3">
			{#each Array(5) as _}
				<div class="flex items-center gap-4">
					<Skeleton class="h-10 w-full" />
				</div>
			{/each}
		</div>
	{:else if error && domains.length === 0}
		<!-- Error state -->
		<div class="flex flex-col items-center justify-center py-12 text-center">
			<p class="text-sm text-destructive">{error}</p>
			<Button variant="outline" class="mt-4" onclick={loadDomains}>Retry</Button>
		</div>
	{:else if filteredDomains.length === 0}
		<!-- Empty state -->
		{#if activeTab === 'all' && domains.length === 0}
			<EmptyState
				icon={Globe}
				title="No domains yet"
				description="Add your first domain to get started with hosting."
			>
				{#snippet actions()}
					<Button onclick={openAddDialog}>
						<Plus class="mr-2 h-4 w-4" />
						Add Domain
					</Button>
				{/snippet}
			</EmptyState>
		{:else}
			<EmptyState
				icon={Globe}
				title="No {activeTab} domains"
				description="No domains match the selected filter."
			/>
		{/if}
	{:else}
		<!-- Domains table -->
		<div class="rounded-md border overflow-x-auto">
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Domain</Table.Head>
						<Table.Head>Type</Table.Head>
						<Table.Head>PHP</Table.Head>
						<Table.Head>SSL</Table.Head>
						<Table.Head>Status</Table.Head>
						<Table.Head class="w-[70px]">Actions</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each filteredDomains as domain (domain.id)}
						<Table.Row>
							<!-- Domain name + doc root -->
							<Table.Cell>
								<div>
									<a href={`/domains/${domain.id}`} class="font-medium hover:underline">{domain.domain}</a>
									{#if domain.document_root}
										<p class="text-xs text-muted-foreground">{domain.document_root}</p>
									{/if}
								</div>
							</Table.Cell>

							<!-- Type -->
							<Table.Cell>
								<StatusBadge status={domain.domain_type} />
							</Table.Cell>

							<!-- PHP version -->
							<Table.Cell>
								<span class="text-sm">{domain.php_version ?? '---'}</span>
							</Table.Cell>

							<!-- SSL -->
							<Table.Cell>
								{#if domain.ssl_enabled}
									<Lock class="h-4 w-4 text-emerald-500" />
								{:else}
									<ShieldOff class="h-4 w-4 text-muted-foreground" />
								{/if}
							</Table.Cell>

							<!-- Status -->
							<Table.Cell>
								<StatusBadge status={domain.status ?? 'active'} />
								{#if domain.site_offline}
									<span
										class="ml-1 inline-flex items-center rounded-md bg-red-500/10 px-2 py-0.5 text-xs font-medium text-red-600 dark:text-red-400"
										title="Taken offline: its web server configuration is broken. Open the domain to repair it."
									>
										Offline: config broken
									</span>
								{/if}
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
										<DropdownMenu.Item onclick={() => goto(`/domains/${domain.id}`)}>
											<Eye class="mr-2 h-4 w-4" />
											View
										</DropdownMenu.Item>
										<DropdownMenu.Separator />
										<DropdownMenu.Item
											class="text-destructive focus:text-destructive"
											onclick={() => openDeleteDialog(domain)}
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
	{/if}
</div>

<!-- Add Domain Dialog -->
<Dialog.Root bind:open={addDialogOpen}>
	<Dialog.Content class="sm:max-w-[425px]">
		<Dialog.Header>
			<Dialog.Title>Add Domain</Dialog.Title>
			<Dialog.Description>
				Add a new domain to your hosting account.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<!-- Domain name -->
			<div class="grid gap-2">
				<Label for="domain-name">Domain Name</Label>
				<Input
					id="domain-name"
					placeholder="example.com"
					bind:value={newDomain}
					disabled={addLoading}
				/>
				<ZonePicker bind:domain={newDomain} />
			</div>

			<!-- Domain type -->
			<div class="grid gap-2">
				<Label>Domain Type</Label>
				<Select.Root type="single" bind:value={newType}>
					<Select.Trigger class="w-full" disabled={addLoading}>
						{newType === 'main'
							? 'Main'
							: newType === 'addon'
								? 'Addon'
								: newType === 'subdomain'
									? 'Subdomain'
									: 'Alias'}
					</Select.Trigger>
					<Select.Content>
						{#if !hasMainDomain}
							<Select.Item value="main">Main</Select.Item>
						{/if}
						<Select.Item value="addon">Addon</Select.Item>
						<Select.Item value="subdomain">Subdomain</Select.Item>
						<Select.Item value="alias">Alias</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>

			<!-- PHP version -->
			<div class="grid gap-2">
				<Label>PHP Version</Label>
				<Select.Root type="single" bind:value={newPhpVersion}>
					<Select.Trigger class="w-full" disabled={addLoading}>
						PHP {newPhpVersion}
					</Select.Trigger>
					<Select.Content>
						{#each phpVersionOptions as version (version)}
							<Select.Item value={version} label="PHP {version}">PHP {version}</Select.Item>
						{/each}
					</Select.Content>
				</Select.Root>
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (addDialogOpen = false)} disabled={addLoading}>
				Cancel
			</Button>
			<Button onclick={handleAddDomain} disabled={addLoading}>
				{#if addLoading}
					Creating...
				{:else}
					Create Domain
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Delete Confirmation Dialog -->
<DomainDeleteDialog
	bind:open={deleteDialogOpen}
	domain={domainToDelete}
	onDeleted={async () => {
		domainToDelete = null;
		await loadDomains();
	}}
/>
