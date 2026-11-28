<script lang="ts">
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { toast } from 'svelte-sonner';
	import {
		Network,
		ChevronDown,
		ChevronRight,
		Pencil,
		Plus,
		Trash2,
		Shield,
		Server
	} from '@lucide/svelte';
	import { auth, type User } from '$lib/stores/auth';
	import { domainsApi } from '$lib/api/domains';
	import { dnsApi } from '$lib/api/dns';
	import type { Domain, DnsRecord } from '$lib/types';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Select from '$lib/components/ui/select';

	let loading = $state(true);
	let domains: Domain[] = $state([]);
	let recordsByDomain = $state<Record<string, DnsRecord[]>>({});
	let expandedDomains = $state<Set<string>>(new Set());
	let currentUser = $state<User | null>(null);

	// Server Infrastructure DNS state
	let serverRecords = $state<DnsRecord[]>([]);
	let serverHostname = $state('');
	let serverExpanded = $state(true);
	let serverDialogOpen = $state(false);
	let serverDialogMode = $state<'create' | 'edit'>('create');
	let serverActionLoading = $state(false);
	let serverEditRecord = $state<DnsRecord | null>(null);
	let serverDeleteOpen = $state(false);
	let serverDeleteTarget = $state<DnsRecord | null>(null);

	// Server DNS form fields
	let serverFormType = $state('A');
	let serverFormName = $state('');
	let serverFormContent = $state('');
	let serverFormTtl = $state('3600');
	let serverFormPriority = $state('10');

	let showPriority = $derived(serverFormType === 'MX' || serverFormType === 'SRV');

	$effect(() => {
		const unsub = auth.subscribe((state) => {
			currentUser = state.user;
		});
		return unsub;
	});

	const isAdmin = $derived(currentUser?.role === 'admin');

	async function loadServerRecords() {
		try {
			serverRecords = await dnsApi.listServer();
		} catch (err) {
			toast.error('Failed to load server infrastructure DNS records', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	async function loadServerHostname() {
		try {
			const res = await dnsApi.getServerHostname();
			serverHostname = res.hostname;
		} catch (err) {
			toast.error('Failed to load the server hostname', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	onMount(async () => {
		try {
			// Load server infrastructure DNS (admin only). The two calls are
			// independent: a failing hostname lookup must not discard the
			// records that loaded fine, and neither failure is silent.
			if (currentUser?.role === 'admin') {
				await Promise.all([loadServerRecords(), loadServerHostname()]);
			}

			domains =
				currentUser?.role === 'admin'
					? await domainsApi.listAll()
					: await domainsApi.listMine();

			const results = await Promise.all(
				domains.map(async (d) => {
					try {
						const records = await dnsApi.list(d.id);
						return { domainId: d.id, records };
					} catch {
						return { domainId: d.id, records: [] };
					}
				})
			);
			const map: Record<string, DnsRecord[]> = {};
			for (const r of results) {
				map[r.domainId] = r.records;
			}
			recordsByDomain = map;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load DNS data');
		} finally {
			loading = false;
		}
	});

	function toggleDomain(domainId: string) {
		const next = new Set(expandedDomains);
		if (next.has(domainId)) {
			next.delete(domainId);
		} else {
			next.add(domainId);
		}
		expandedDomains = next;
	}

	function getRecordTypeBadgeVariant(
		type: string
	): 'default' | 'secondary' | 'outline' | 'destructive' {
		switch (type) {
			case 'A':
			case 'AAAA':
				return 'default';
			case 'MX':
				return 'secondary';
			case 'CNAME':
				return 'outline';
			case 'TXT':
				return 'secondary';
			default:
				return 'outline';
		}
	}

	let totalRecords = $derived(
		Object.values(recordsByDomain).reduce((sum, recs) => sum + recs.length, 0)
	);

	// ── Server Infrastructure DNS handlers ────────────────────────────

	function openServerAddDialog() {
		serverDialogMode = 'create';
		serverEditRecord = null;
		serverFormType = 'A';
		serverFormName = '';
		serverFormContent = '';
		serverFormTtl = '3600';
		serverFormPriority = '10';
		serverDialogOpen = true;
	}

	function openServerEditDialog(record: DnsRecord) {
		serverDialogMode = 'edit';
		serverEditRecord = record;
		serverFormType = record.record_type;
		serverFormName = record.name;
		serverFormContent = record.content;
		serverFormTtl = String(record.ttl ?? 3600);
		serverFormPriority = String(record.priority ?? 10);
		serverDialogOpen = true;
	}

	async function handleServerSubmit() {
		if (!serverFormName.trim() || !serverFormContent.trim()) {
			toast.error('Name and content are required');
			return;
		}
		serverActionLoading = true;
		try {
			if (serverDialogMode === 'create') {
				const data = {
					record_type: serverFormType,
					name: serverFormName.trim(),
					content: serverFormContent.trim(),
					ttl: parseInt(serverFormTtl) || 3600,
					priority: showPriority ? parseInt(serverFormPriority) || undefined : undefined
				};
				const record = await dnsApi.createServer(data);
				serverRecords = [...serverRecords, record];
				toast.success('Infrastructure record created');
			} else if (serverEditRecord) {
				const data = {
					content: serverFormContent.trim(),
					ttl: parseInt(serverFormTtl) || 3600,
					priority: showPriority ? parseInt(serverFormPriority) || undefined : undefined
				};
				const updated = await dnsApi.updateServer(serverEditRecord.id, data);
				serverRecords = serverRecords.map((r) => (r.id === updated.id ? updated : r));
				toast.success('Infrastructure record updated');
			}
			serverDialogOpen = false;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to save record');
		} finally {
			serverActionLoading = false;
		}
	}

	function confirmServerDelete(record: DnsRecord) {
		serverDeleteTarget = record;
		serverDeleteOpen = true;
	}

	async function handleServerDelete() {
		if (!serverDeleteTarget) return;
		try {
			await dnsApi.deleteServer(serverDeleteTarget.id);
			serverRecords = serverRecords.filter((r) => r.id !== serverDeleteTarget!.id);
			toast.success('Infrastructure record deleted');
			serverDeleteTarget = null;
			serverDeleteOpen = false;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete record');
		}
	}
</script>

<svelte:head>
	<title>{pageTitle('DNS Zone Editor', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="DNS Zone Editor"
		description="View and manage DNS records across all your domains."
	/>

	{#if loading}
		<div class="grid gap-4 sm:grid-cols-3">
			{#each Array(3) as _, i (i)}
				<Skeleton class="h-24 w-full" />
			{/each}
		</div>
		<Skeleton class="h-64 w-full" />
	{:else}
		<!-- Summary -->
		<div class="grid gap-4 sm:grid-cols-3">
			{#if isAdmin}
				<Card.Root>
					<Card.Content class="flex items-center gap-3">
						<div class="rounded-lg bg-orange-500/10 p-2">
							<Shield class="h-5 w-5 text-orange-500" />
						</div>
						<div>
							<p class="text-2xl font-bold">{serverRecords.length}</p>
							<p class="text-sm text-muted-foreground">Infrastructure Records</p>
						</div>
					</Card.Content>
				</Card.Root>
			{/if}
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-primary/10 p-2">
						<Network class="h-5 w-5 text-primary" />
					</div>
					<div>
						<p class="text-2xl font-bold">{domains.length}</p>
						<p class="text-sm text-muted-foreground">DNS Zones</p>
					</div>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-primary/10 p-2">
						<Server class="h-5 w-5 text-primary" />
					</div>
					<div>
						<p class="text-2xl font-bold">{totalRecords}</p>
						<p class="text-sm text-muted-foreground">Total Records</p>
					</div>
				</Card.Content>
			</Card.Root>
		</div>

		<!-- Server Infrastructure DNS (admin only) -->
		{#if isAdmin}
			<Card.Root class="border-orange-500/30">
				<button
					class="flex w-full flex-wrap items-center justify-between gap-3 px-6 py-4 text-left hover:bg-muted/50 transition-colors"
					onclick={() => (serverExpanded = !serverExpanded)}
				>
					<div class="flex min-w-0 items-center gap-3">
						{#if serverExpanded}
							<ChevronDown class="h-4 w-4 text-muted-foreground" />
						{:else}
							<ChevronRight class="h-4 w-4 text-muted-foreground" />
						{/if}
						<div class="flex items-center gap-2">
							<Shield class="h-5 w-5 text-orange-500" />
							<div>
								<div class="flex items-center gap-2">
									<p class="font-medium">Server Infrastructure DNS</p>
									<Badge variant="outline" class="border-orange-500/50 text-orange-600"
										>Infrastructure</Badge
									>
								</div>
								<p class="text-sm text-muted-foreground">
									{serverHostname || 'Server hostname unavailable'} &mdash; {serverRecords.length}
									record{serverRecords.length !== 1 ? 's' : ''}
								</p>
							</div>
						</div>
					</div>
					<Button
						variant="outline"
						size="sm"
						onclick={(e) => {
							e.stopPropagation();
							openServerAddDialog();
						}}
					>
						<Plus class="mr-1.5 h-3.5 w-3.5" />
						Add Record
					</Button>
				</button>

				{#if serverExpanded}
					<Card.Content class="pt-0">
						<div class="rounded-md border overflow-x-auto">
							<Table.Root>
								<Table.Header>
									<Table.Row>
										<Table.Head class="w-[80px]">Type</Table.Head>
										<Table.Head>Name</Table.Head>
										<Table.Head>Content</Table.Head>
										<Table.Head class="w-[80px]">TTL</Table.Head>
										<Table.Head class="w-[80px]">Priority</Table.Head>
										<Table.Head class="w-[100px] text-right">Actions</Table.Head>
									</Table.Row>
								</Table.Header>
								<Table.Body>
									{#if serverRecords.length === 0}
										<Table.Row>
											<Table.Cell colspan={6} class="py-6 text-center text-sm text-muted-foreground">
												No infrastructure records yet — add the nameserver, panel, mail and
												webmail records for this server.
											</Table.Cell>
										</Table.Row>
									{/if}
									{#each serverRecords as record (record.id)}
										<Table.Row>
											<Table.Cell>
												<Badge variant={getRecordTypeBadgeVariant(record.record_type)}>
													{record.record_type}
												</Badge>
											</Table.Cell>
											<Table.Cell class="font-mono text-sm">{record.name}</Table.Cell>
											<Table.Cell class="max-w-xs truncate font-mono text-sm">
												{record.content}
											</Table.Cell>
											<Table.Cell class="text-sm text-muted-foreground">
												{record.ttl ?? 3600}
											</Table.Cell>
											<Table.Cell class="text-sm text-muted-foreground">
												{record.priority ?? '-'}
											</Table.Cell>
											<Table.Cell class="text-right">
												<div class="flex items-center justify-end gap-1">
													<Button
														variant="ghost"
														size="icon"
														class="h-7 w-7"
														onclick={() => openServerEditDialog(record)}
													>
														<Pencil class="h-3.5 w-3.5" />
													</Button>
													<Button
														variant="ghost"
														size="icon"
														class="h-7 w-7 text-destructive"
														onclick={() => confirmServerDelete(record)}
													>
														<Trash2 class="h-3.5 w-3.5" />
													</Button>
												</div>
											</Table.Cell>
										</Table.Row>
									{/each}
								</Table.Body>
							</Table.Root>
						</div>
						<p class="mt-2 text-xs text-muted-foreground">
							These records are protected from customer domain deletion. They ensure nameservers,
							panel, mail, and webmail remain operational.
						</p>
					</Card.Content>
				{/if}
			</Card.Root>
		{/if}

		{#if domains.length === 0 && serverRecords.length === 0}
			<EmptyState
				icon={Network}
				title="No domains"
				description="Add a domain first to manage DNS records."
			>
				{#snippet actions()}
					<Button onclick={() => goto('/domains')}>Go to Domains</Button>
				{/snippet}
			</EmptyState>
		{:else}
			<!-- Domain list with expandable DNS records -->
			<div class="space-y-3">
				{#each domains as domain (domain.id)}
					{@const records = recordsByDomain[domain.id] ?? []}
					{@const isExpanded = expandedDomains.has(domain.id)}
					<Card.Root>
						<button
							class="flex w-full items-center justify-between px-6 py-4 text-left hover:bg-muted/50 transition-colors"
							onclick={() => toggleDomain(domain.id)}
						>
							<div class="flex items-center gap-3">
								{#if isExpanded}
									<ChevronDown class="h-4 w-4 text-muted-foreground" />
								{:else}
									<ChevronRight class="h-4 w-4 text-muted-foreground" />
								{/if}
								<div>
									<p class="font-medium">{domain.domain}</p>
									<p class="text-sm text-muted-foreground">
										{records.length} record{records.length !== 1 ? 's' : ''}
									</p>
								</div>
							</div>
							<Button
								variant="outline"
								size="sm"
								onclick={(e) => {
									e.stopPropagation();
									goto(`/domains/${domain.id}?tab=dns`);
								}}
							>
								<Pencil class="mr-1.5 h-3.5 w-3.5" />
								Edit Zone
							</Button>
						</button>

						{#if isExpanded && records.length > 0}
							<Card.Content class="pt-0">
								<div class="rounded-md border overflow-x-auto">
									<Table.Root>
										<Table.Header>
											<Table.Row>
												<Table.Head class="w-[80px]">Type</Table.Head>
												<Table.Head>Name</Table.Head>
												<Table.Head>Content</Table.Head>
												<Table.Head class="w-[80px]">TTL</Table.Head>
												<Table.Head class="w-[80px]">Priority</Table.Head>
											</Table.Row>
										</Table.Header>
										<Table.Body>
											{#each records as record (record.id)}
												<Table.Row>
													<Table.Cell>
														<Badge variant={getRecordTypeBadgeVariant(record.record_type)}>
															{record.record_type}
														</Badge>
													</Table.Cell>
													<Table.Cell class="font-mono text-sm">{record.name}</Table.Cell>
													<Table.Cell class="max-w-xs truncate font-mono text-sm">
														{record.content}
													</Table.Cell>
													<Table.Cell class="text-sm text-muted-foreground">
														{record.ttl ?? 3600}
													</Table.Cell>
													<Table.Cell class="text-sm text-muted-foreground">
														{record.priority ?? '-'}
													</Table.Cell>
												</Table.Row>
											{/each}
										</Table.Body>
									</Table.Root>
								</div>
							</Card.Content>
						{:else if isExpanded}
							<Card.Content class="pt-0">
								<p class="py-4 text-center text-sm text-muted-foreground">
									No DNS records for this domain.
								</p>
							</Card.Content>
						{/if}
					</Card.Root>
				{/each}
			</div>
		{/if}
	{/if}
</div>

<!-- Server Infrastructure DNS Dialog -->
<Dialog.Root bind:open={serverDialogOpen}>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>
				{serverDialogMode === 'create' ? 'Add Infrastructure Record' : 'Edit Infrastructure Record'}
			</Dialog.Title>
			<Dialog.Description>
				{serverDialogMode === 'create'
					? 'Add a DNS record to the server infrastructure zone.'
					: 'Update the infrastructure DNS record.'}
			</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-4 py-4">
			<div class="space-y-2">
				<Label>Record Type</Label>
				<Select.Root
					type="single"
					value={serverFormType}
					onValueChange={(v) => {
						if (v) serverFormType = v;
					}}
					disabled={serverDialogMode === 'edit'}
				>
					<Select.Trigger class="w-full">
						{serverFormType}
					</Select.Trigger>
					<Select.Content>
						{#each ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA', 'NS'] as t (t)}
							<Select.Item value={t}>{t}</Select.Item>
						{/each}
					</Select.Content>
				</Select.Root>
			</div>
			<div class="space-y-2">
				<Label>Name</Label>
				<Input
					bind:value={serverFormName}
					placeholder="@ or subdomain (e.g. panel, ns1)"
					disabled={serverDialogMode === 'edit'}
				/>
			</div>
			<div class="space-y-2">
				<Label>Content</Label>
				<Input bind:value={serverFormContent} placeholder="Record value" />
			</div>
			<div class="grid grid-cols-2 gap-4">
				<div class="space-y-2">
					<Label>TTL (seconds)</Label>
					<Input bind:value={serverFormTtl} type="number" min="60" max="86400" />
				</div>
				{#if showPriority}
					<div class="space-y-2">
						<Label>Priority</Label>
						<Input bind:value={serverFormPriority} type="number" min="0" max="65535" />
					</div>
				{/if}
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (serverDialogOpen = false)}>Cancel</Button>
			<Button onclick={handleServerSubmit} disabled={serverActionLoading}>
				{serverActionLoading
					? 'Saving...'
					: serverDialogMode === 'create'
						? 'Create Record'
						: 'Save Changes'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Server Infrastructure DNS Delete Confirmation -->
<ConfirmDialog
	bind:open={serverDeleteOpen}
	title="Delete Infrastructure Record"
	description="Are you sure you want to delete this infrastructure DNS record? This may affect panel accessibility."
	confirmLabel="Delete"
	onConfirm={handleServerDelete}
/>
