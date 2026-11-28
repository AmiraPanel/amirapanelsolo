<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		FileWarning,
		Plus,
		Pencil,
		Trash2,
		Loader2,
		Globe,
		AlertTriangle,
		ShieldAlert
	} from '@lucide/svelte';
	import { domainsApi } from '$lib/api/domains';
	import { errorPagesApi } from '$lib/api/error-pages';
	import type {
		Domain,
		CustomErrorPage,
		CreateErrorPageRequest,
		UpdateErrorPageRequest
	} from '$lib/types';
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
	let errorPages: CustomErrorPage[] = $state([]);
	let loading = $state(true);
	let dataLoading = $state(false);

	// Create dialog
	let createDialogOpen = $state(false);
	let createLoading = $state(false);
	let newErrorCode = $state('404');
	let newPagePath = $state('');

	// Edit dialog
	let editDialogOpen = $state(false);
	let editLoading = $state(false);
	let editingPage: CustomErrorPage | null = $state(null);
	let editPagePath = $state('');
	let editIsActive = $state(true);

	// Delete dialog
	let deleteDialogOpen = $state(false);
	let pageToDelete: CustomErrorPage | null = $state(null);

	// Error code options
	const errorCodes = [
		{ value: '400', label: '400 Bad Request' },
		{ value: '401', label: '401 Unauthorized' },
		{ value: '403', label: '403 Forbidden' },
		{ value: '404', label: '404 Not Found' },
		{ value: '500', label: '500 Internal Server Error' },
		{ value: '502', label: '502 Bad Gateway' },
		{ value: '503', label: '503 Service Unavailable' }
	];

	// ── Derived stats ──────────────────────────────────────────────────
	let totalPages = $derived(errorPages.length);
	let activeCount = $derived(errorPages.filter((p) => p.is_active).length);
	let clientErrorCount = $derived(errorPages.filter((p) => p.error_code >= 400 && p.error_code < 500).length);
	let serverErrorCount = $derived(errorPages.filter((p) => p.error_code >= 500).length);
	let selectedDomain = $derived(domains.find((d) => d.id === selectedDomainId));

	// ── Validation ─────────────────────────────────────────────────────
	let createFormValid = $derived(newPagePath.trim().length > 0 && newErrorCode.length > 0);
	let editFormValid = $derived(editPagePath.trim().length > 0);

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

	async function loadErrorPages() {
		if (!selectedDomainId) return;
		dataLoading = true;
		try {
			errorPages = await errorPagesApi.list(selectedDomainId);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load error pages');
			errorPages = [];
		} finally {
			dataLoading = false;
		}
	}

	function handleDomainChange(domainId: string) {
		selectedDomainId = domainId;
		errorPages = [];
		loadErrorPages();
	}

	onMount(() => {
		loadDomains();
	});

	// ── Create error page ──────────────────────────────────────────────
	function resetCreateForm() {
		newErrorCode = '404';
		newPagePath = '';
	}

	function openCreateDialog() {
		resetCreateForm();
		createDialogOpen = true;
	}

	async function handleCreate() {
		if (!createFormValid || !selectedDomainId) return;

		createLoading = true;
		try {
			const request: CreateErrorPageRequest = {
				error_code: parseInt(newErrorCode),
				page_path: newPagePath.trim()
			};
			await errorPagesApi.create(selectedDomainId, request);
			toast.success(`Error page for ${newErrorCode} created successfully`);
			createDialogOpen = false;
			await loadErrorPages();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to create error page');
		} finally {
			createLoading = false;
		}
	}

	// ── Edit error page ────────────────────────────────────────────────
	function openEditDialog(page: CustomErrorPage) {
		editingPage = page;
		editPagePath = page.page_path;
		editIsActive = page.is_active;
		editDialogOpen = true;
	}

	async function handleEdit() {
		if (!editingPage || !editFormValid || !selectedDomainId) return;

		editLoading = true;
		try {
			const request: UpdateErrorPageRequest = {
				page_path: editPagePath.trim(),
				is_active: editIsActive
			};
			await errorPagesApi.update(selectedDomainId, editingPage.id, request);
			toast.success(`Error page for ${editingPage.error_code} updated successfully`);
			editDialogOpen = false;
			editingPage = null;
			await loadErrorPages();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update error page');
		} finally {
			editLoading = false;
		}
	}

	// ── Delete error page ──────────────────────────────────────────────
	function openDeleteDialog(page: CustomErrorPage) {
		pageToDelete = page;
		deleteDialogOpen = true;
	}

	async function handleDelete() {
		if (!pageToDelete || !selectedDomainId) return;

		try {
			await errorPagesApi.delete(selectedDomainId, pageToDelete.id);
			toast.success(`Error page for ${pageToDelete.error_code} deleted successfully`);
			pageToDelete = null;
			await loadErrorPages();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete error page');
			throw err;
		}
	}

	// ── Helpers ────────────────────────────────────────────────────────
	function getErrorCodeLabel(code: number): string {
		const found = errorCodes.find((e) => e.value === String(code));
		return found ? found.label : String(code);
	}

	function getErrorCodeColor(code: number): string {
		if (code >= 500) return 'bg-red-500/15 text-red-600 hover:bg-red-500/20 dark:text-red-400';
		if (code === 403 || code === 401) return 'bg-amber-500/15 text-amber-600 hover:bg-amber-500/20 dark:text-amber-400';
		if (code === 404) return 'bg-blue-500/15 text-blue-600 hover:bg-blue-500/20 dark:text-blue-400';
		return 'bg-orange-500/15 text-orange-600 hover:bg-orange-500/20 dark:text-orange-400';
	}
</script>

<svelte:head>
	<title>Error Pages - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<!-- Header -->
	<PageHeader title="Custom Error Pages" description="Configure custom error pages for your domains.">
		{#snippet actions()}
			<Button onclick={openCreateDialog} disabled={!selectedDomainId}>
				<Plus class="mr-2 h-4 w-4" />
				Add Error Page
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
				description="Choose a domain above to manage its custom error pages."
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
							<FileWarning class="h-5 w-5 text-primary" />
						</div>
						<div>
							<p class="text-2xl font-bold">{totalPages}</p>
							<p class="text-sm text-muted-foreground">Total Error Pages</p>
						</div>
					</Card.Content>
				</Card.Root>
				<Card.Root>
					<Card.Content class="flex items-center gap-3">
						<div class="rounded-lg bg-emerald-500/10 p-2">
							<FileWarning class="h-5 w-5 text-emerald-500" />
						</div>
						<div>
							<p class="text-2xl font-bold">{activeCount}</p>
							<p class="text-sm text-muted-foreground">Active</p>
						</div>
					</Card.Content>
				</Card.Root>
				<Card.Root>
					<Card.Content class="flex items-center gap-3">
						<div class="rounded-lg bg-amber-500/10 p-2">
							<AlertTriangle class="h-5 w-5 text-amber-500" />
						</div>
						<div>
							<p class="text-2xl font-bold">{clientErrorCount}</p>
							<p class="text-sm text-muted-foreground">Client Errors (4xx)</p>
						</div>
					</Card.Content>
				</Card.Root>
				<Card.Root>
					<Card.Content class="flex items-center gap-3">
						<div class="rounded-lg bg-red-500/10 p-2">
							<ShieldAlert class="h-5 w-5 text-red-500" />
						</div>
						<div>
							<p class="text-2xl font-bold">{serverErrorCount}</p>
							<p class="text-sm text-muted-foreground">Server Errors (5xx)</p>
						</div>
					</Card.Content>
				</Card.Root>
			</div>

			<!-- Error pages table or empty state -->
			{#if errorPages.length === 0}
				<EmptyState
					icon={FileWarning}
					title="No custom error pages"
					description="Add your first custom error page for {selectedDomain?.domain ?? 'this domain'}."
				>
					{#snippet actions()}
						<Button onclick={openCreateDialog}>
							<Plus class="mr-2 h-4 w-4" />
							Add Error Page
						</Button>
					{/snippet}
				</EmptyState>
			{:else}
				<Card.Root>
					<Card.Header>
						<Card.Title>All Error Pages</Card.Title>
						<Card.Description>
							Custom error pages for <span class="font-medium">{selectedDomain?.domain}</span>.
						</Card.Description>
					</Card.Header>
					<Card.Content>
						<div class="rounded-md border overflow-x-auto">
							<Table.Root>
								<Table.Header>
									<Table.Row>
										<Table.Head>Error Code</Table.Head>
										<Table.Head>Page Path</Table.Head>
										<Table.Head>Status</Table.Head>
										<Table.Head class="w-[100px]">Actions</Table.Head>
									</Table.Row>
								</Table.Header>
								<Table.Body>
									{#each errorPages as page (page.id)}
										<Table.Row>
											<Table.Cell>
												<Badge variant="default" class={getErrorCodeColor(page.error_code)}>
													{page.error_code}
												</Badge>
											</Table.Cell>
											<Table.Cell class="font-mono text-sm">{page.page_path}</Table.Cell>
											<Table.Cell>
												{#if page.is_active}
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
														onclick={() => openEditDialog(page)}
													>
														<Pencil class="h-3.5 w-3.5" />
														<span class="sr-only">Edit error page {page.error_code}</span>
													</Button>
													<Button
														variant="ghost"
														size="icon"
														class="h-8 w-8 text-destructive hover:text-destructive"
														title="Delete"
														onclick={() => openDeleteDialog(page)}
													>
														<Trash2 class="h-3.5 w-3.5" />
														<span class="sr-only">Delete error page {page.error_code}</span>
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

<!-- Create Error Page Dialog -->
<Dialog.Root bind:open={createDialogOpen}>
	<Dialog.Content class="sm:max-w-[425px]">
		<Dialog.Header>
			<Dialog.Title>Add Error Page</Dialog.Title>
			<Dialog.Description>
				Create a custom error page for <span class="font-medium">{selectedDomain?.domain ?? ''}</span>.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label>Error Code</Label>
				<Select.Root type="single" bind:value={newErrorCode}>
					<Select.Trigger class="w-full">
						{errorCodes.find((e) => e.value === newErrorCode)?.label ?? 'Select error code'}
					</Select.Trigger>
					<Select.Content>
						{#each errorCodes as code (code.value)}
							<Select.Item value={code.value}>{code.label}</Select.Item>
						{/each}
					</Select.Content>
				</Select.Root>
			</div>
			<div class="grid gap-2">
				<Label for="page-path">Page Path</Label>
				<Input
					id="page-path"
					placeholder="/errors/404.html"
					bind:value={newPagePath}
					disabled={createLoading}
				/>
				<p class="text-xs text-muted-foreground">
					Path relative to the document root.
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
					Add Error Page
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Edit Error Page Dialog -->
<Dialog.Root bind:open={editDialogOpen}>
	<Dialog.Content class="sm:max-w-[425px]">
		<Dialog.Header>
			<Dialog.Title>Edit Error Page</Dialog.Title>
			<Dialog.Description>
				Update the error page for
				<span class="font-medium">{editingPage?.error_code ?? ''}</span>.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="edit-page-path">Page Path</Label>
				<Input
					id="edit-page-path"
					placeholder="/errors/404.html"
					bind:value={editPagePath}
					disabled={editLoading}
				/>
				<p class="text-xs text-muted-foreground">
					Path relative to the document root.
				</p>
			</div>
			<div class="flex items-center justify-between gap-4">
				<div class="space-y-0.5">
					<Label for="edit-active">Active</Label>
					<p class="text-xs text-muted-foreground">
						Enable or disable this custom error page.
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
	title="Delete Error Page"
	description="Are you sure you want to delete the custom error page for {pageToDelete?.error_code ?? ''}? This action cannot be undone."
	confirmLabel="Delete"
	onConfirm={handleDelete}
/>
