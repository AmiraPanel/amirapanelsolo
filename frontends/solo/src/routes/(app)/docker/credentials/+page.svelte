<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		KeyRound,
		Plus,
		Loader2,
		Pencil,
		Trash2,
		CheckCircle2,
		XCircle,
		Eye,
		EyeOff,
		ShieldCheck,
		ArrowLeft,
		FlaskConical
	} from '@lucide/svelte';
	import { gitCredentialsApi } from '$lib/api/git-credentials';
	import type { GitCredential, CreateGitCredentialRequest, UpdateGitCredentialRequest } from '$lib/types';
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
	let credentials: GitCredential[] = $state([]);
	let loading = $state(true);

	// Create dialog
	let createDialogOpen = $state(false);
	let createLoading = $state(false);
	let createName = $state('');
	let createProvider: string = $state('github');
	let createUsername = $state('');
	let createHost = $state('');
	let createToken = $state('');
	let createShowToken = $state(false);

	// Edit dialog
	let editDialogOpen = $state(false);
	let editLoading = $state(false);
	let editCredential: GitCredential | null = $state(null);
	let editName = $state('');
	let editToken = $state('');
	let editShowToken = $state(false);

	// Delete dialog
	let deleteDialogOpen = $state(false);
	let credentialToDelete: GitCredential | null = $state(null);

	// Test tracking (per credential)
	let testingIds = $state<Set<string>>(new Set());

	// ── Derived ────────────────────────────────────────────────────────
	let createFormValid = $derived(
		createName.trim().length > 0 &&
			createToken.trim().length > 0 &&
			(createProvider !== 'other' || createHost.trim().length > 0)
	);

	// ── Data loading ───────────────────────────────────────────────────
	async function loadCredentials() {
		loading = true;
		try {
			credentials = await gitCredentialsApi.list();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load credentials');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadCredentials();
	});

	// ── Create Credential ──────────────────────────────────────────────
	function resetCreateForm() {
		createName = '';
		createProvider = 'github';
		createUsername = '';
		createHost = '';
		createToken = '';
		createShowToken = false;
	}

	function openCreateDialog() {
		resetCreateForm();
		createDialogOpen = true;
	}

	async function handleCreate() {
		if (!createFormValid) return;

		createLoading = true;
		try {
			const request: CreateGitCredentialRequest = {
				name: createName.trim(),
				provider: createProvider,
				token: createToken.trim()
			};

			if (createUsername.trim()) {
				request.username = createUsername.trim();
			}
			if (createProvider === 'other') {
				request.host = createHost.trim();
			}

			await gitCredentialsApi.create(request);
			toast.success('Credential created successfully');
			createDialogOpen = false;
			await loadCredentials();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to create credential');
		} finally {
			createLoading = false;
		}
	}

	// ── Edit Credential ────────────────────────────────────────────────
	function openEditDialog(cred: GitCredential) {
		editCredential = cred;
		editName = cred.name;
		editToken = '';
		editShowToken = false;
		editDialogOpen = true;
	}

	async function handleEdit() {
		if (!editCredential) return;
		if (!editName.trim()) return;

		editLoading = true;
		try {
			const request: UpdateGitCredentialRequest = {
				name: editName.trim()
			};

			if (editToken.trim()) {
				request.token = editToken.trim();
			}

			await gitCredentialsApi.update(editCredential.id, request);
			toast.success('Credential updated successfully');
			editDialogOpen = false;
			await loadCredentials();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update credential');
		} finally {
			editLoading = false;
		}
	}

	// ── Test Credential ────────────────────────────────────────────────
	function addTestingId(id: string) {
		testingIds = new Set([...testingIds, id]);
	}

	function removeTestingId(id: string) {
		const cleared = new Set(testingIds);
		cleared.delete(id);
		testingIds = cleared;
	}

	async function handleTest(cred: GitCredential) {
		addTestingId(cred.id);
		try {
			const result = await gitCredentialsApi.test(cred.id);
			if (result.is_verified) {
				toast.success(`Credential "${cred.name}" verified successfully`);
			} else {
				toast.error(result.last_test_error ?? `Credential "${cred.name}" verification failed`);
			}
			await loadCredentials();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to test credential');
		} finally {
			removeTestingId(cred.id);
		}
	}

	// ── Delete Credential ──────────────────────────────────────────────
	function openDeleteDialog(cred: GitCredential) {
		credentialToDelete = cred;
		deleteDialogOpen = true;
	}

	async function handleDelete() {
		if (!credentialToDelete) return;

		try {
			await gitCredentialsApi.delete(credentialToDelete.id);
			toast.success(`Credential "${credentialToDelete.name}" deleted`);
			credentialToDelete = null;
			loadCredentials().catch(() => {
				toast.error('Failed to refresh credentials');
			});
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete credential');
			throw err;
		}
	}

	// ── Helpers ─────────────────────────────────────────────────────────
	function providerLabel(provider: string): string {
		switch (provider) {
			case 'github':
				return 'GitHub';
			case 'gitlab':
				return 'GitLab';
			default:
				return provider;
		}
	}

	function providerBadgeClass(provider: string): string {
		switch (provider) {
			case 'github':
				return 'bg-neutral-500/15 text-neutral-700 hover:bg-neutral-500/20 dark:text-neutral-300';
			case 'gitlab':
				return 'bg-orange-500/15 text-orange-600 hover:bg-orange-500/20 dark:text-orange-400';
			default:
				return 'bg-blue-500/15 text-blue-600 hover:bg-blue-500/20 dark:text-blue-400';
		}
	}
</script>

<svelte:head>
	<title>Git Credentials - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Git Credentials"
		description="Manage personal access tokens for Git providers."
	>
		{#snippet actions()}
			<a href="/docker">
				<Button variant="outline">
					<ArrowLeft class="mr-2 h-4 w-4" />
					Back to Docker
				</Button>
			</a>
		{/snippet}
	</PageHeader>

	<!-- Info Banner -->
	<div class="flex items-start gap-3 rounded-lg border border-blue-200 bg-blue-50 p-4 dark:border-blue-900 dark:bg-blue-950/50">
		<ShieldCheck class="mt-0.5 h-5 w-5 shrink-0 text-blue-600 dark:text-blue-400" />
		<p class="text-sm text-blue-800 dark:text-blue-300">
			Personal access tokens are encrypted at rest and never shown after creation.
		</p>
	</div>

	{#if loading}
		<div class="space-y-4">
			<Skeleton class="h-12 w-full" />
			<Skeleton class="h-12 w-full" />
			<Skeleton class="h-12 w-full" />
		</div>
	{:else if credentials.length === 0}
		<EmptyState
			icon={KeyRound}
			title="No Git credentials"
			description="Add a personal access token to connect to GitHub, GitLab, or other Git providers."
		>
			{#snippet actions()}
				<Button onclick={openCreateDialog}>
					<Plus class="mr-2 h-4 w-4" />
					Add Credential
				</Button>
			{/snippet}
		</EmptyState>
	{:else}
		<Card.Root>
			<Card.Header>
				<Card.Title>Credentials</Card.Title>
				<Card.Description>
					{credentials.length} credential{credentials.length !== 1 ? 's' : ''}
				</Card.Description>
			</Card.Header>
			<Card.Content>
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Name</Table.Head>
								<Table.Head>Provider</Table.Head>
								<Table.Head>Verified</Table.Head>
								<Table.Head>Last Tested</Table.Head>
								<Table.Head class="w-[160px]">Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each credentials as cred (cred.id)}
								<Table.Row>
									<Table.Cell class="font-medium">
										{cred.name}
										{#if cred.username}
											<span class="ml-1 text-xs text-muted-foreground">
												({cred.username})
											</span>
										{/if}
									</Table.Cell>
									<Table.Cell>
										<Badge
											variant="default"
											class={providerBadgeClass(cred.provider)}
										>
											{providerLabel(cred.provider)}
										</Badge>
									</Table.Cell>
									<Table.Cell>
										{#if cred.is_verified}
											<div class="flex items-center gap-1.5 text-emerald-600 dark:text-emerald-400">
												<CheckCircle2 class="h-4 w-4" />
												<span class="text-sm">Verified</span>
											</div>
										{:else}
											<div class="flex items-center gap-1.5 text-muted-foreground">
												<XCircle class="h-4 w-4" />
												<span class="text-sm">Not verified</span>
											</div>
										{/if}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{#if cred.last_test_at}
											{relativeTime(cred.last_test_at)}
										{:else}
											Never
										{/if}
									</Table.Cell>
									<Table.Cell>
										<div class="flex items-center gap-1">
											<Button
												variant="ghost"
												size="icon"
												class="h-8 w-8"
												title="Test connection"
												disabled={testingIds.has(cred.id)}
												onclick={() => handleTest(cred)}
											>
												{#if testingIds.has(cred.id)}
													<Loader2 class="h-3.5 w-3.5 animate-spin" />
												{:else}
													<FlaskConical class="h-3.5 w-3.5" />
												{/if}
												<span class="sr-only">Test {cred.name}</span>
											</Button>
											<Button
												variant="ghost"
												size="icon"
												class="h-8 w-8"
												title="Edit"
												onclick={() => openEditDialog(cred)}
											>
												<Pencil class="h-3.5 w-3.5" />
												<span class="sr-only">Edit {cred.name}</span>
											</Button>
											<Button
												variant="ghost"
												size="icon"
												class="h-8 w-8 text-destructive hover:text-destructive"
												title="Delete"
												onclick={() => openDeleteDialog(cred)}
											>
												<Trash2 class="h-3.5 w-3.5" />
												<span class="sr-only">Delete {cred.name}</span>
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
						Add Credential
					</Button>
				</div>
			</Card.Content>
		</Card.Root>
	{/if}
</div>

<!-- Create Credential Dialog -->
<Dialog.Root bind:open={createDialogOpen}>
	<Dialog.Content class="sm:max-w-[500px]">
		<Dialog.Header>
			<Dialog.Title>Add Git Credential</Dialog.Title>
			<Dialog.Description>
				Add a personal access token for a Git provider.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="cr-name">Name</Label>
				<Input
					id="cr-name"
					placeholder="My GitHub Token"
					bind:value={createName}
					disabled={createLoading}
				/>
			</div>
			<div class="grid gap-2">
				<Label for="cr-provider">Provider</Label>
				<Select.Root
					type="single"
					value={createProvider}
					onValueChange={(v) => {
						if (v) createProvider = v;
					}}
				>
					<Select.Trigger id="cr-provider" class="w-full" disabled={createLoading}>
						<span>{providerLabel(createProvider)}</span>
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="github">GitHub</Select.Item>
						<Select.Item value="gitlab">GitLab</Select.Item>
						<Select.Item value="other">Other</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>
			{#if createProvider === 'other'}
				<div class="grid gap-2">
					<Label for="cr-host">Git server</Label>
					<Input
						id="cr-host"
						placeholder="git.example.com"
						bind:value={createHost}
						disabled={createLoading}
					/>
					<p class="text-xs text-muted-foreground">
						The token is only ever sent to this server, over HTTPS.
					</p>
				</div>
			{/if}
			<div class="grid gap-2">
				<Label for="cr-username">Username <span class="text-muted-foreground">(optional)</span></Label>
				<Input
					id="cr-username"
					placeholder="your-username"
					bind:value={createUsername}
					disabled={createLoading}
				/>
			</div>
			<div class="grid gap-2">
				<Label for="cr-token">Personal Access Token</Label>
				<div class="relative">
					<Input
						id="cr-token"
						type={createShowToken ? 'text' : 'password'}
						placeholder="ghp_xxxxxxxxxxxxxxxxxxxx"
						bind:value={createToken}
						disabled={createLoading}
						class="pr-10"
					/>
					<Button
						variant="ghost"
						size="icon"
						class="absolute right-0 top-0 h-full w-10 hover:bg-transparent"
						onclick={() => (createShowToken = !createShowToken)}
						disabled={createLoading}
					>
						{#if createShowToken}
							<EyeOff class="h-4 w-4 text-muted-foreground" />
						{:else}
							<Eye class="h-4 w-4 text-muted-foreground" />
						{/if}
						<span class="sr-only">{createShowToken ? 'Hide' : 'Show'} token</span>
					</Button>
				</div>
			</div>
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

<!-- Edit Credential Dialog -->
<Dialog.Root bind:open={editDialogOpen}>
	<Dialog.Content class="sm:max-w-[500px]">
		<Dialog.Header>
			<Dialog.Title>Edit Credential</Dialog.Title>
			<Dialog.Description>
				{#if editCredential}
					Update settings for "{editCredential.name}".
				{/if}
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="ed-name">Name</Label>
				<Input
					id="ed-name"
					placeholder="My GitHub Token"
					bind:value={editName}
					disabled={editLoading}
				/>
			</div>
			<div class="grid gap-2">
				<Label for="ed-token">
					New Token <span class="text-muted-foreground">(leave blank to keep current)</span>
				</Label>
				<div class="relative">
					<Input
						id="ed-token"
						type={editShowToken ? 'text' : 'password'}
						placeholder="ghp_xxxxxxxxxxxxxxxxxxxx"
						bind:value={editToken}
						disabled={editLoading}
						class="pr-10"
					/>
					<Button
						variant="ghost"
						size="icon"
						class="absolute right-0 top-0 h-full w-10 hover:bg-transparent"
						onclick={() => (editShowToken = !editShowToken)}
						disabled={editLoading}
					>
						{#if editShowToken}
							<EyeOff class="h-4 w-4 text-muted-foreground" />
						{:else}
							<Eye class="h-4 w-4 text-muted-foreground" />
						{/if}
						<span class="sr-only">{editShowToken ? 'Hide' : 'Show'} token</span>
					</Button>
				</div>
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (editDialogOpen = false)} disabled={editLoading}>
				Cancel
			</Button>
			<Button onclick={handleEdit} disabled={editLoading || !editName.trim()}>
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
	title="Delete Credential"
	description="Are you sure you want to delete &quot;{credentialToDelete?.name ?? ''}&quot;? Any deployments using this credential will no longer be able to pull from the repository. This action cannot be undone."
	confirmLabel="Delete"
	onConfirm={handleDelete}
/>
