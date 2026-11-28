<script lang="ts">
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { toast } from 'svelte-sonner';
	import { Shield, ShieldCheck, ShieldX, ShieldAlert, ArrowRight } from '@lucide/svelte';
	import { auth, type User } from '$lib/stores/auth';
	import { domainsApi } from '$lib/api/domains';
	import { sslApi } from '$lib/api/ssl';
	import type { Domain, SslStatus } from '$lib/types';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import StatusBadge from '$lib/components/common/status-badge.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';

	let loading = $state(true);
	let domains: Domain[] = $state([]);
	let sslByDomain = $state<Record<string, SslStatus | null>>({});
	let currentUser: User | null = $state(null);

	$effect(() => {
		const unsub = auth.subscribe((state) => {
			currentUser = state.user;
		});
		return unsub;
	});

	onMount(async () => {
		try {
			domains =
				currentUser?.role === 'admin'
					? await domainsApi.listAll()
					: await domainsApi.listMine();

			const results = await Promise.all(
				domains.map(async (d) => {
					try {
						const status = await sslApi.getStatus(d.id);
						return { domainId: d.id, status };
					} catch {
						return { domainId: d.id, status: null };
					}
				})
			);
			const map: Record<string, SslStatus | null> = {};
			for (const r of results) {
				map[r.domainId] = r.status;
			}
			sslByDomain = map;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load SSL data');
		} finally {
			loading = false;
		}
	});

	let securedCount = $derived(
		Object.values(sslByDomain).filter((s) => s?.ssl_enabled).length
	);
	let expiringCount = $derived(
		Object.values(sslByDomain).filter(
			(s) => s?.ssl_enabled && s.days_until_expiry != null && s.days_until_expiry <= 30
		).length
	);

	function formatDate(dateStr: string | null | undefined): string {
		if (!dateStr) return '-';
		return new Date(dateStr).toLocaleDateString();
	}

	function getExpiryBadge(days: number | null | undefined): { variant: 'default' | 'secondary' | 'outline' | 'destructive'; text: string } {
		if (days == null) return { variant: 'outline', text: '-' };
		if (days <= 0) return { variant: 'destructive', text: 'Expired' };
		if (days <= 7) return { variant: 'destructive', text: `${days}d` };
		if (days <= 30) return { variant: 'secondary', text: `${days}d` };
		return { variant: 'outline', text: `${days}d` };
	}
</script>

<svelte:head>
	<title>{pageTitle('SSL/TLS', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="SSL/TLS Certificates"
		description="Overview of SSL certificate status across all your domains."
	/>

	{#if loading}
		<div class="grid gap-4 sm:grid-cols-3">
			{#each Array(3) as _, i (i)}
				<Skeleton class="h-24 w-full" />
			{/each}
		</div>
		<Skeleton class="h-64 w-full" />
	{:else if domains.length === 0}
		<EmptyState
			icon={Shield}
			title="No domains"
			description="Add a domain first to manage SSL certificates."
		>
			{#snippet actions()}
				<Button onclick={() => goto('/domains')}>Go to Domains</Button>
			{/snippet}
		</EmptyState>
	{:else}
		<!-- Summary -->
		<div class="grid gap-4 sm:grid-cols-3">
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-primary/10 p-2">
						<Shield class="h-5 w-5 text-primary" />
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
						<p class="text-2xl font-bold">{securedCount}</p>
						<p class="text-sm text-muted-foreground">SSL Secured</p>
					</div>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-amber-500/10 p-2">
						<ShieldAlert class="h-5 w-5 text-amber-500" />
					</div>
					<div>
						<p class="text-2xl font-bold">{expiringCount}</p>
						<p class="text-sm text-muted-foreground">Expiring Soon</p>
					</div>
				</Card.Content>
			</Card.Root>
		</div>

		<!-- SSL status table -->
		<Card.Root>
			<Card.Header>
				<Card.Title>Certificate Status</Card.Title>
				<Card.Description>SSL certificate details for all domains</Card.Description>
			</Card.Header>
			<Card.Content>
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Domain</Table.Head>
								<Table.Head>Status</Table.Head>
								<Table.Head>Issuer</Table.Head>
								<Table.Head>Expires</Table.Head>
								<Table.Head>Auto-Renew</Table.Head>
								<Table.Head class="w-[100px]">Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each domains as domain (domain.id)}
								{@const ssl = sslByDomain[domain.id]}
								{@const expiry = getExpiryBadge(ssl?.days_until_expiry)}
								<Table.Row>
									<Table.Cell class="font-medium">{domain.domain}</Table.Cell>
									<Table.Cell>
										{#if ssl?.ssl_enabled}
											<Badge variant="default" class="bg-emerald-500">
												<ShieldCheck class="mr-1 h-3 w-3" />
												Secured
											</Badge>
										{:else}
											<Badge variant="outline">
												<ShieldX class="mr-1 h-3 w-3" />
												Not Secured
											</Badge>
										{/if}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{ssl?.issuer ?? '-'}
									</Table.Cell>
									<Table.Cell>
										{#if ssl?.ssl_enabled}
											<Badge variant={expiry.variant}>{expiry.text}</Badge>
											<span class="ml-1 text-xs text-muted-foreground">
												{formatDate(ssl?.valid_until)}
											</span>
										{:else}
											<span class="text-sm text-muted-foreground">-</span>
										{/if}
									</Table.Cell>
									<Table.Cell>
										{#if ssl?.ssl_enabled}
											<Badge variant={ssl.auto_renew ? 'default' : 'outline'}>
												{ssl.auto_renew ? 'Yes' : 'No'}
											</Badge>
										{:else}
											<span class="text-sm text-muted-foreground">-</span>
										{/if}
									</Table.Cell>
									<Table.Cell>
										<Button
											variant="ghost"
											size="sm"
											onclick={() => goto(`/domains/${domain.id}?tab=ssl`)}
										>
											<ArrowRight class="mr-1 h-3.5 w-3.5" />
											Manage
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
</div>
