<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { toast } from 'svelte-sonner';
	import { KeyRound, ShieldCheck, ShieldX, ArrowRight, Copy } from '@lucide/svelte';
	import { emailAdminApi, type DkimDomainStatus } from '$lib/api/email-admin';
	import { emailApi } from '$lib/api/email';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import StatusBadge from '$lib/components/common/status-badge.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';

	let loading = $state(true);
	let domains = $state<DkimDomainStatus[]>([]);
	let generating = $state<string | null>(null);

	// DNS record viewer
	let viewDomain = $state<DkimDomainStatus | null>(null);
	let viewOpen = $state(false);

	onMount(async () => {
		await loadDkim();
	});

	async function loadDkim() {
		try {
			domains = await emailAdminApi.listDkim();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load DKIM status');
		} finally {
			loading = false;
		}
	}

	async function handleGenerate(domainId: string) {
		generating = domainId;
		try {
			await emailApi.generateDkim(domainId);
			toast.success('DKIM key generated');
			await loadDkim();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to generate DKIM');
		} finally {
			generating = null;
		}
	}

	function viewDnsRecord(domain: DkimDomainStatus) {
		viewDomain = domain;
		viewOpen = true;
	}

	async function copyToClipboard(text: string) {
		try {
			await navigator.clipboard.writeText(text);
			toast.success('Copied to clipboard');
		} catch {
			toast.error('Failed to copy');
		}
	}

	let enabledCount = $derived(domains.filter((d) => d.has_dkim).length);
</script>

<svelte:head>
	<title>DKIM Manager - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="DKIM Manager"
		description="Manage DKIM signing keys for all domains."
	/>

	{#if loading}
		<div class="grid gap-4 sm:grid-cols-2">
			<Skeleton class="h-24 w-full" />
			<Skeleton class="h-24 w-full" />
		</div>
		<Skeleton class="h-64 w-full" />
	{:else if domains.length === 0}
		<EmptyState
			icon={KeyRound}
			title="No domains"
			description="Add domains to manage DKIM signing."
		>
			{#snippet actions()}
				<Button onclick={() => goto('/domains')}>Go to Domains</Button>
			{/snippet}
		</EmptyState>
	{:else}
		<!-- Summary -->
		<div class="grid gap-4 sm:grid-cols-2">
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-primary/10 p-2">
						<KeyRound class="h-5 w-5 text-primary" />
					</div>
					<div>
						<p class="text-2xl font-bold">{domains.length}</p>
						<p class="text-sm text-muted-foreground">Total Domains</p>
					</div>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-emerald-500/10 p-2">
						<ShieldCheck class="h-5 w-5 text-emerald-500" />
					</div>
					<div>
						<p class="text-2xl font-bold">{enabledCount}</p>
						<p class="text-sm text-muted-foreground">DKIM Enabled</p>
					</div>
				</Card.Content>
			</Card.Root>
		</div>

		<!-- DKIM Status Table -->
		<Card.Root>
			<Card.Header>
				<Card.Title>DKIM Status</Card.Title>
				<Card.Description>DKIM signing key status for each domain</Card.Description>
			</Card.Header>
			<Card.Content>
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Domain</Table.Head>
								<Table.Head>DKIM Status</Table.Head>
								<Table.Head>Selector</Table.Head>
								<Table.Head>Created</Table.Head>
								<Table.Head class="w-[200px]">Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each domains as domain (domain.domain_id)}
								<Table.Row>
									<Table.Cell class="font-medium">{domain.domain}</Table.Cell>
									<Table.Cell>
										{#if domain.has_dkim}
											<Badge variant="default" class="bg-emerald-500">
												<ShieldCheck class="mr-1 h-3 w-3" />
												Enabled
											</Badge>
										{:else}
											<Badge variant="outline">
												<ShieldX class="mr-1 h-3 w-3" />
												Not Set
											</Badge>
										{/if}
									</Table.Cell>
									<Table.Cell class="font-mono text-sm text-muted-foreground">
										{domain.selector ?? '-'}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{domain.created_at
											? new Date(domain.created_at).toLocaleDateString()
											: '-'}
									</Table.Cell>
									<Table.Cell>
										<div class="flex items-center gap-1">
											{#if domain.has_dkim}
												<Button
													variant="outline"
													size="sm"
													onclick={() => viewDnsRecord(domain)}
												>
													View DNS
												</Button>
												<Button
													variant="ghost"
													size="sm"
													onclick={() => handleGenerate(domain.domain_id)}
													disabled={generating === domain.domain_id}
												>
													{generating === domain.domain_id ? 'Regenerating...' : 'Regenerate'}
												</Button>
											{:else}
												<Button
													size="sm"
													onclick={() => handleGenerate(domain.domain_id)}
													disabled={generating === domain.domain_id}
												>
													{generating === domain.domain_id ? 'Generating...' : 'Generate DKIM'}
												</Button>
											{/if}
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
</div>

<!-- DNS Record Viewer Dialog -->
<Dialog.Root bind:open={viewOpen}>
	<Dialog.Content class="sm:max-w-2xl">
		<Dialog.Header>
			<Dialog.Title>DKIM DNS Record — {viewDomain?.domain}</Dialog.Title>
			<Dialog.Description>
				Add this TXT record to your DNS zone to enable DKIM verification.
			</Dialog.Description>
		</Dialog.Header>

		{#if viewDomain?.dns_record}
			<div class="space-y-4 py-4">
				<div class="space-y-2">
					<p class="text-sm font-medium">Record Name</p>
					<div class="flex items-center gap-2">
						<code class="flex-1 rounded bg-muted px-3 py-2 text-sm">
							{viewDomain.selector}._domainkey.{viewDomain.domain}
						</code>
						<Button
							variant="ghost"
							size="icon"
							onclick={() =>
								copyToClipboard(
									`${viewDomain?.selector}._domainkey.${viewDomain?.domain}`
								)}
						>
							<Copy class="h-4 w-4" />
						</Button>
					</div>
				</div>

				<div class="space-y-2">
					<p class="text-sm font-medium">Record Type</p>
					<code class="block rounded bg-muted px-3 py-2 text-sm">TXT</code>
				</div>

				<div class="space-y-2">
					<p class="text-sm font-medium">Record Value</p>
					<div class="flex items-start gap-2">
						<code class="flex-1 rounded bg-muted px-3 py-2 text-sm break-all">
							{viewDomain.dns_record}
						</code>
						<Button
							variant="ghost"
							size="icon"
							onclick={() => copyToClipboard(viewDomain?.dns_record ?? '')}
						>
							<Copy class="h-4 w-4" />
						</Button>
					</div>
				</div>
			</div>
		{/if}

		<Dialog.Footer>
			<Button variant="outline" onclick={() => (viewOpen = false)}>Close</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
