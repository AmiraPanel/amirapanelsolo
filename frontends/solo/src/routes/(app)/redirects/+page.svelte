<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		ArrowRightLeft,
		Plus,
		Pencil,
		Trash2,
		Loader2,
		Globe,
		Regex,
		ArrowRight
	} from '@lucide/svelte';
	import { domainsApi } from '$lib/api/domains';
	import { redirectsApi } from '$lib/api/redirects';
	import type {
		Domain,
		UrlRedirect,
		CreateRedirectRequest,
		UpdateRedirectRequest,
		RedirectScope
	} from '$lib/types';
	import { getWebServer } from '$lib/stores/web-server';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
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
	let redirects: UrlRedirect[] = $state([]);
	let loading = $state(true);
	let dataLoading = $state(false);

	// Create dialog
	let createDialogOpen = $state(false);
	let createLoading = $state(false);
	let newSourcePath = $state('');
	let newDestinationUrl = $state('');
	let newRedirectType = $state('301');
	let newIsRegex = $state(false);
	let newScope: RedirectScope = $state('path');
	let newKeepQuery = $state(true);

	// MiraServe variant (staging): folders, the whole site and www instead of
	// regular expressions. On Nginx this page is exactly as before.
	let isVariant = $state(false);

	const SCOPE_LABELS: Record<RedirectScope, string> = {
		path: 'One page (exact path)',
		folder: 'A folder and everything in it',
		site: 'The whole site, to another address',
		www_to_apex: 'www to the address without www',
		apex_to_www: 'The address without www to www'
	};

	function scopeOf(r: UrlRedirect): RedirectScope {
		return r.scope ? r.scope : 'path';
	}


	function needsSource(scope: RedirectScope): boolean {
		return scope === 'path' || scope === 'folder';
	}

	function needsDestination(scope: RedirectScope): boolean {
		return scope === 'path' || scope === 'folder' || scope === 'site';
	}

	/** What the table shows as the source. */
	function sourceLabel(r: UrlRedirect, domain: string): string {
		switch (scopeOf(r)) {
			case 'folder':
				return r.source_path;
			case 'site':
				return 'Every page';
			case 'www_to_apex':
				return `www.${domain}`;
			case 'apex_to_www':
				return domain;
			default:
				return r.source_path;
		}
	}

	function handleScopeChange(scope: string) {
		newScope = scope as RedirectScope;
	}

	// Edit dialog
	let editDialogOpen = $state(false);
	let editLoading = $state(false);
	let editingRedirect: UrlRedirect | null = $state(null);
	let editSourcePath = $state('');
	let editDestinationUrl = $state('');
	let editRedirectType = $state('301');
	let editIsRegex = $state(false);
	let editIsActive = $state(true);
	let editScope: RedirectScope = $state('path');
	let editKeepQuery = $state(false);

	// Delete dialog
	let deleteDialogOpen = $state(false);
	let redirectToDelete: UrlRedirect | null = $state(null);

	// ── Derived stats ──────────────────────────────────────────────────
	let totalRedirects = $derived(redirects.length);
	let permanentCount = $derived(redirects.filter((r) => r.redirect_type === 301).length);
	let temporaryCount = $derived(redirects.filter((r) => r.redirect_type === 302).length);
	let activeCount = $derived(redirects.filter((r) => r.is_active).length);
	let selectedDomain = $derived(domains.find((d) => d.id === selectedDomainId));

	// ── Validation ─────────────────────────────────────────────────────
	let createFormValid = $derived(
		(!needsSource(newScope) || newSourcePath.trim().length > 0) &&
			(!needsDestination(newScope) || newDestinationUrl.trim().length > 0)
	);
	let editFormValid = $derived(
		(!needsSource(editScope) || editSourcePath.trim().length > 0) &&
			(!needsDestination(editScope) || editDestinationUrl.trim().length > 0)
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

	async function loadRedirects() {
		if (!selectedDomainId) return;
		dataLoading = true;
		try {
			redirects = await redirectsApi.list(selectedDomainId);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load redirects');
			redirects = [];
		} finally {
			dataLoading = false;
		}
	}

	function handleDomainChange(domainId: string) {
		selectedDomainId = domainId;
		redirects = [];
		loadRedirects();
	}

	onMount(() => {
		loadDomains();
		getWebServer().then((info) => {
			isVariant = info.server === 'miraserve';
		});
	});

	// ── Create redirect ────────────────────────────────────────────────
	function resetCreateForm() {
		newSourcePath = '';
		newDestinationUrl = '';
		newRedirectType = '301';
		newIsRegex = false;
		newScope = 'path';
		newKeepQuery = true;
	}

	function openCreateDialog() {
		resetCreateForm();
		createDialogOpen = true;
	}

	async function handleCreate() {
		if (!createFormValid || !selectedDomainId) return;

		createLoading = true;
		try {
			const request: CreateRedirectRequest = {
				// The server sets what a scope does not ask for.
				source_path: needsSource(newScope) ? newSourcePath.trim() : '/',
				destination_url: needsDestination(newScope) ? newDestinationUrl.trim() : '/',
				redirect_type: parseInt(newRedirectType),
				// A regular expression is its own kind: only with "one page".
				is_regex: isVariant && newScope !== 'path' ? false : newIsRegex
			};
			if (isVariant) {
				request.scope = newScope;
				request.keep_query = newKeepQuery;
			}
			await redirectsApi.create(selectedDomainId, request);
			toast.success('Redirect created successfully');
			createDialogOpen = false;
			await loadRedirects();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to create redirect');
		} finally {
			createLoading = false;
		}
	}

	// ── Edit redirect ──────────────────────────────────────────────────
	function openEditDialog(redirect: UrlRedirect) {
		editingRedirect = redirect;
		editSourcePath = redirect.source_path;
		editDestinationUrl = redirect.destination_url;
		editRedirectType = String(redirect.redirect_type);
		editIsRegex = redirect.is_regex;
		editIsActive = redirect.is_active;
		editScope = scopeOf(redirect);
		editKeepQuery = redirect.keep_query ?? false;
		editDialogOpen = true;
	}

	async function handleEdit() {
		if (!editingRedirect || !editFormValid || !selectedDomainId) return;

		editLoading = true;
		try {
			const request: UpdateRedirectRequest = {
				redirect_type: parseInt(editRedirectType),
				is_regex: editIsRegex,
				is_active: editIsActive
			};
			if (needsSource(editScope)) request.source_path = editSourcePath.trim();
			if (needsDestination(editScope)) request.destination_url = editDestinationUrl.trim();
			if (isVariant) request.keep_query = editKeepQuery;
			await redirectsApi.update(selectedDomainId, editingRedirect.id, request);
			toast.success('Redirect updated successfully');
			editDialogOpen = false;
			editingRedirect = null;
			await loadRedirects();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update redirect');
		} finally {
			editLoading = false;
		}
	}

	// ── Delete redirect ────────────────────────────────────────────────
	function openDeleteDialog(redirect: UrlRedirect) {
		redirectToDelete = redirect;
		deleteDialogOpen = true;
	}

	async function handleDelete() {
		if (!redirectToDelete || !selectedDomainId) return;

		try {
			await redirectsApi.delete(selectedDomainId, redirectToDelete.id);
			toast.success('Redirect deleted successfully');
			redirectToDelete = null;
			await loadRedirects();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete redirect');
			throw err;
		}
	}
</script>

<svelte:head>
	<title>URL Redirects - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<!-- Header -->
	<PageHeader title="URL Redirects" description="Manage URL redirects for your domains.">
		{#snippet actions()}
			<Button onclick={openCreateDialog} disabled={!selectedDomainId}>
				<Plus class="mr-2 h-4 w-4" />
				Add Redirect
			</Button>
		{/snippet}
	</PageHeader>

	{#if loading}
		<!-- Loading skeletons -->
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
				description="Choose a domain above to manage its URL redirects."
			/>
		{:else if dataLoading}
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
							<ArrowRightLeft class="h-5 w-5 text-primary" />
						</div>
						<div>
							<p class="text-2xl font-bold">{totalRedirects}</p>
							<p class="text-sm text-muted-foreground">Total Redirects</p>
						</div>
					</Card.Content>
				</Card.Root>
				<Card.Root>
					<Card.Content class="flex items-center gap-3">
						<div class="rounded-lg bg-blue-500/10 p-2">
							<ArrowRight class="h-5 w-5 text-blue-500" />
						</div>
						<div>
							<p class="text-2xl font-bold">{permanentCount}</p>
							<p class="text-sm text-muted-foreground">301 Permanent</p>
						</div>
					</Card.Content>
				</Card.Root>
				<Card.Root>
					<Card.Content class="flex items-center gap-3">
						<div class="rounded-lg bg-amber-500/10 p-2">
							<ArrowRight class="h-5 w-5 text-amber-500" />
						</div>
						<div>
							<p class="text-2xl font-bold">{temporaryCount}</p>
							<p class="text-sm text-muted-foreground">302 Temporary</p>
						</div>
					</Card.Content>
				</Card.Root>
				<Card.Root>
					<Card.Content class="flex items-center gap-3">
						<div class="rounded-lg bg-emerald-500/10 p-2">
							<ArrowRightLeft class="h-5 w-5 text-emerald-500" />
						</div>
						<div>
							<p class="text-2xl font-bold">{activeCount}</p>
							<p class="text-sm text-muted-foreground">Active</p>
						</div>
					</Card.Content>
				</Card.Root>
			</div>

			<!-- Redirects table or empty state -->
			{#if redirects.length === 0}
				<EmptyState
					icon={ArrowRightLeft}
					title="No redirects"
					description="Create your first URL redirect for {selectedDomain?.domain ?? 'this domain'}."
				>
					{#snippet actions()}
						<Button onclick={openCreateDialog}>
							<Plus class="mr-2 h-4 w-4" />
							Add Redirect
						</Button>
					{/snippet}
				</EmptyState>
			{:else}
				<Card.Root>
					<Card.Header>
						<Card.Title>All Redirects</Card.Title>
						<Card.Description>
							URL redirects for <span class="font-medium">{selectedDomain?.domain}</span>.
						</Card.Description>
					</Card.Header>
					<Card.Content>
						<div class="rounded-md border overflow-x-auto">
							<Table.Root>
								<Table.Header>
									<Table.Row>
										<Table.Head>Source Path</Table.Head>
										<Table.Head>Destination URL</Table.Head>
										<Table.Head>Type</Table.Head>
										<Table.Head>{isVariant ? 'Covers' : 'Regex'}</Table.Head>
										<Table.Head>Status</Table.Head>
										<Table.Head class="w-[100px]">Actions</Table.Head>
									</Table.Row>
								</Table.Header>
								<Table.Body>
									{#each redirects as redirect (redirect.id)}
										<Table.Row>
											<Table.Cell class="font-mono text-sm">{sourceLabel(redirect, selectedDomain?.domain ?? '')}</Table.Cell>
											<Table.Cell class="max-w-[300px] truncate text-sm text-muted-foreground">
												{redirect.destination_url}
											</Table.Cell>
											<Table.Cell>
												{#if redirect.redirect_type === 301}
													<Badge variant="default" class="bg-blue-500/15 text-blue-600 hover:bg-blue-500/20 dark:text-blue-400">
														301
													</Badge>
												{:else}
													<Badge variant="outline">302</Badge>
												{/if}
											</Table.Cell>
											<Table.Cell>
												{#if isVariant}
													<span class="text-sm">{redirect.is_regex ? 'Regular expression' : SCOPE_LABELS[scopeOf(redirect)]}</span>
													{#if redirect.keep_query}
														<span class="block text-xs text-muted-foreground">keeps the query string</span>
													{/if}
												{:else if redirect.is_regex}
													<Badge variant="default" class="bg-purple-500/15 text-purple-600 hover:bg-purple-500/20 dark:text-purple-400">
														Yes
													</Badge>
												{:else}
													<span class="text-sm text-muted-foreground">No</span>
												{/if}
											</Table.Cell>
											<Table.Cell>
												{#if redirect.is_active}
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
														title="Edit"
														onclick={() => openEditDialog(redirect)}
													>
														<Pencil class="h-3.5 w-3.5" />
														<span class="sr-only">Edit redirect</span>
													</Button>
													<Button
														variant="ghost"
														size="icon"
														class="h-8 w-8 text-destructive hover:text-destructive"
														title="Delete"
														onclick={() => openDeleteDialog(redirect)}
													>
														<Trash2 class="h-3.5 w-3.5" />
														<span class="sr-only">Delete redirect</span>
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
		{/if}
	{/if}
</div>

<!-- Create Redirect Dialog -->
<Dialog.Root bind:open={createDialogOpen}>
	<Dialog.Content class="sm:max-w-[500px]">
		<Dialog.Header>
			<Dialog.Title>Add Redirect</Dialog.Title>
			<Dialog.Description>
				Create a new URL redirect for <span class="font-medium">{selectedDomain?.domain ?? ''}</span>.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			{#if isVariant}
				<div class="grid gap-2">
					<Label>What to redirect</Label>
					<Select.Root type="single" value={newScope} onValueChange={handleScopeChange}>
						<Select.Trigger class="w-full">{SCOPE_LABELS[newScope]}</Select.Trigger>
						<Select.Content>
							<Select.Item value="path">{SCOPE_LABELS.path}</Select.Item>
							<Select.Item value="folder">{SCOPE_LABELS.folder}</Select.Item>
							<Select.Item value="site">{SCOPE_LABELS.site}</Select.Item>
							<Select.Item value="www_to_apex">www.{selectedDomain?.domain ?? 'example.com'} to {selectedDomain?.domain ?? 'example.com'}</Select.Item>
							<Select.Item value="apex_to_www">{selectedDomain?.domain ?? 'example.com'} to www.{selectedDomain?.domain ?? 'example.com'}</Select.Item>
						</Select.Content>
					</Select.Root>
					<p class="text-xs text-muted-foreground">
						{#if newScope === 'folder'}
							/old/a/b goes to /new/a/b: the part after the folder is kept.
						{:else if newScope === 'site'}
							Every page goes to the same page on the other address.
						{:else if newScope === 'www_to_apex' || newScope === 'apex_to_www'}
							The site keeps answering on one name; the other only redirects. The
							certificate must cover both names.
						{:else}
							Only this exact path is redirected.
						{/if}
					</p>
				</div>
			{/if}
			{#if needsSource(newScope)}
				<div class="grid gap-2">
					<Label for="source-path">{newScope === 'folder' ? 'Folder' : 'Source Path'}</Label>
					<Input
						id="source-path"
						placeholder={newScope === 'folder' ? '/old' : '/old-page'}
						bind:value={newSourcePath}
						disabled={createLoading}
					/>
				</div>
			{/if}
			{#if needsDestination(newScope)}
				<div class="grid gap-2">
					<Label for="dest-url">
						{newScope === 'folder' ? 'New folder or address' : newScope === 'site' ? 'New address' : 'Destination URL'}
					</Label>
					<Input
						id="dest-url"
						placeholder={newScope === 'folder'
							? '/new or https://new.example.com'
							: newScope === 'site'
								? 'https://new.example.com'
								: 'https://example.com/new-page'}
						bind:value={newDestinationUrl}
						disabled={createLoading}
					/>
				</div>
			{/if}
			<div class="grid gap-2">
				<Label>Redirect Type</Label>
				<Select.Root type="single" bind:value={newRedirectType}>
					<Select.Trigger class="w-full">
						{newRedirectType === '301' ? '301 Permanent' : '302 Temporary'}
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="301">301 Permanent</Select.Item>
						<Select.Item value="302">302 Temporary</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>
			{#if isVariant}
				<div class="flex items-center justify-between gap-4">
					<div class="space-y-0.5">
						<Label for="create-keep-query">Keep the query string</Label>
						<p class="text-xs text-muted-foreground">
							The part after "?" goes along (?page=2 stays ?page=2).
						</p>
					</div>
					<Switch id="create-keep-query" bind:checked={newKeepQuery} disabled={createLoading} />
				</div>
			{/if}
			{#if !isVariant || newScope === 'path'}
				<div class="flex items-center justify-between gap-4">
					<div class="space-y-0.5">
						<Label for="create-regex">Regex Match</Label>
						<p class="text-xs text-muted-foreground">
							{#if isVariant}
								The source is a regular expression searched in the path; $1 to $9 in the
								destination are its groups. No (?i), no look-ahead.
							{:else}
								Treat the source path as a regular expression.
							{/if}
						</p>
					</div>
					<Switch
						id="create-regex"
						bind:checked={newIsRegex}
						disabled={createLoading}
					/>
				</div>
			{/if}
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
					Add Redirect
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Edit Redirect Dialog -->
<Dialog.Root bind:open={editDialogOpen}>
	<Dialog.Content class="sm:max-w-[500px]">
		<Dialog.Header>
			<Dialog.Title>Edit Redirect</Dialog.Title>
			<Dialog.Description>
				Update the redirect configuration.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			{#if isVariant}
				<p class="text-sm text-muted-foreground">
					{SCOPE_LABELS[editScope]}{#if editingRedirect && !needsSource(editScope)}: {sourceLabel(editingRedirect, selectedDomain?.domain ?? '')}{/if}
				</p>
			{/if}
			{#if needsSource(editScope)}
				<div class="grid gap-2">
					<Label for="edit-source-path">{editScope === 'folder' ? 'Folder' : 'Source Path'}</Label>
					<Input
						id="edit-source-path"
						placeholder={editScope === 'folder' ? '/old' : '/old-page'}
						bind:value={editSourcePath}
						disabled={editLoading}
					/>
				</div>
			{/if}
			{#if needsDestination(editScope)}
				<div class="grid gap-2">
					<Label for="edit-dest-url">
						{editScope === 'folder' ? 'New folder or address' : editScope === 'site' ? 'New address' : 'Destination URL'}
					</Label>
					<Input
						id="edit-dest-url"
						placeholder="https://example.com/new-page"
						bind:value={editDestinationUrl}
						disabled={editLoading}
					/>
				</div>
			{/if}
			<div class="grid gap-2">
				<Label>Redirect Type</Label>
				<Select.Root type="single" bind:value={editRedirectType}>
					<Select.Trigger class="w-full">
						{editRedirectType === '301' ? '301 Permanent' : '302 Temporary'}
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="301">301 Permanent</Select.Item>
						<Select.Item value="302">302 Temporary</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>
			{#if isVariant}
				<div class="flex items-center justify-between gap-4">
					<div class="space-y-0.5">
						<Label for="edit-keep-query">Keep the query string</Label>
						<p class="text-xs text-muted-foreground">
							The part after "?" goes along.
						</p>
					</div>
					<Switch id="edit-keep-query" bind:checked={editKeepQuery} disabled={editLoading} />
				</div>
			{/if}
			{#if !isVariant || editScope === 'path'}
				<div class="flex items-center justify-between gap-4">
					<div class="space-y-0.5">
						<Label for="edit-regex">Regex Match</Label>
						<p class="text-xs text-muted-foreground">
							Treat the source path as a regular expression.
						</p>
					</div>
					<Switch
						id="edit-regex"
						bind:checked={editIsRegex}
						disabled={editLoading}
					/>
				</div>
			{/if}
			<div class="flex items-center justify-between gap-4">
				<div class="space-y-0.5">
					<Label for="edit-active">Active</Label>
					<p class="text-xs text-muted-foreground">
						Enable or disable this redirect.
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

<!-- Delete Confirmation Dialog -->
<ConfirmDialog
	bind:open={deleteDialogOpen}
	title="Delete Redirect"
	description="Are you sure you want to delete the redirect from &quot;{redirectToDelete ? sourceLabel(redirectToDelete, selectedDomain?.domain ?? '') : ''}&quot;? This action cannot be undone."
	confirmLabel="Delete"
	onConfirm={handleDelete}
/>
