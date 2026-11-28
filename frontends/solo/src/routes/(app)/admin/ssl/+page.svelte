<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { toast } from 'svelte-sonner';
	import { sslApi } from '$lib/api/ssl';
	import type { SslDashboardEntry } from '$lib/types';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import {
		Shield,
		ShieldCheck,
		ShieldAlert,
		ShieldX,
		RefreshCw,
		Eye,
		CheckCircle2,
		AlertTriangle,
		XCircle
	} from '@lucide/svelte';

	// ── State ──────────────────────────────────────────────────────────
	let loading = $state(true);
	let certificates = $state<SslDashboardEntry[]>([]);

	// ── Derived ────────────────────────────────────────────────────────
	let totalCerts = $derived(certificates.length);

	let expiringSoon = $derived(
		certificates.filter(
			(c) => c.days_until_expiry !== null && c.days_until_expiry > 0 && c.days_until_expiry <= 30
		).length
	);

	let expired = $derived(
		certificates.filter(
			(c) => c.days_until_expiry !== null && c.days_until_expiry <= 0
		).length
	);

	let autoRenewCount = $derived(
		certificates.filter((c) => c.auto_renew).length
	);

	// ── Data loading ───────────────────────────────────────────────────
	async function loadDashboard() {
		loading = true;
		try {
			certificates = await sslApi.dashboard();
		} catch (err) {
			toast.error('Failed to load SSL dashboard', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadDashboard();
	});

	// ── Helpers ────────────────────────────────────────────────────────
	function formatDate(dateStr: string): string {
		return new Date(dateStr).toLocaleDateString(undefined, {
			year: 'numeric',
			month: 'short',
			day: 'numeric'
		});
	}

	function getDaysClass(days: number | null): string {
		if (days === null) return 'text-muted-foreground';
		if (days <= 0) return 'text-red-500 font-medium';
		if (days < 7) return 'text-red-500';
		if (days < 30) return 'text-yellow-500';
		return 'text-emerald-500';
	}

	function getDaysLabel(days: number | null): string {
		if (days === null) return '--';
		if (days <= 0) return 'Expired';
		return `${days} days`;
	}
</script>

<svelte:head>
	<title>SSL Certificates - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<!-- Page Header -->
	<PageHeader
		title="SSL Certificates"
		description="Overview of all SSL certificates across managed domains"
	>
		{#snippet actions()}
			<Button variant="outline" onclick={loadDashboard} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	<!-- Summary Cards -->
	{#if loading}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			{#each Array(4) as _, i (i)}
				<Card.Root>
					<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
						<Skeleton class="h-4 w-24" />
						<Skeleton class="h-4 w-4" />
					</Card.Header>
					<Card.Content>
						<Skeleton class="h-8 w-16" />
					</Card.Content>
				</Card.Root>
			{/each}
		</div>
	{:else}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Total Certificates</Card.Title>
					<ShieldCheck class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold">{totalCerts}</div>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Expiring Soon</Card.Title>
					<ShieldAlert class="h-4 w-4 text-yellow-500" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold">{expiringSoon}</div>
					<p class="text-xs text-muted-foreground">Within 30 days</p>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Expired</Card.Title>
					<ShieldX class="h-4 w-4 text-red-500" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold">{expired}</div>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Auto-Renew Enabled</Card.Title>
					<RefreshCw class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold">{autoRenewCount}</div>
				</Card.Content>
			</Card.Root>
		</div>
	{/if}

	<!-- Certificates Table -->
	{#if loading}
		<div class="rounded-md border overflow-x-auto">
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Domain</Table.Head>
						<Table.Head>Issuer</Table.Head>
						<Table.Head>Valid Until</Table.Head>
						<Table.Head>Days Remaining</Table.Head>
						<Table.Head>Auto-Renew</Table.Head>
						<Table.Head class="w-[80px]">Actions</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each Array(5) as _, i (i)}
						<Table.Row>
							<Table.Cell><Skeleton class="h-4 w-32" /></Table.Cell>
							<Table.Cell><Skeleton class="h-5 w-20 rounded-full" /></Table.Cell>
							<Table.Cell><Skeleton class="h-4 w-24" /></Table.Cell>
							<Table.Cell><Skeleton class="h-4 w-16" /></Table.Cell>
							<Table.Cell><Skeleton class="h-4 w-12" /></Table.Cell>
							<Table.Cell><Skeleton class="h-8 w-8" /></Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		</div>
	{:else if certificates.length === 0}
		<EmptyState
			icon={Shield}
			title="No SSL certificates"
			description="No domains have SSL certificates configured yet."
		/>
	{:else}
		<div class="rounded-md border overflow-x-auto">
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Domain</Table.Head>
						<Table.Head>Issuer</Table.Head>
						<Table.Head>Valid Until</Table.Head>
						<Table.Head>Days Remaining</Table.Head>
						<Table.Head>Auto-Renew</Table.Head>
						<Table.Head class="w-[80px]">Actions</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each certificates as cert (cert.domain_id)}
						<Table.Row>
							<!-- Domain -->
							<Table.Cell>
								<a
									href="/domains/{cert.domain_id}"
									class="font-medium hover:underline"
								>
									{cert.domain}
								</a>
							</Table.Cell>

							<!-- Issuer -->
							<Table.Cell>
								<Badge variant="secondary">
									{cert.issuer === 'letsencrypt' ? "Let's Encrypt" : cert.issuer ?? 'Custom'}
								</Badge>
							</Table.Cell>

							<!-- Valid Until -->
							<Table.Cell class="text-sm">
								{#if cert.valid_until}
									{formatDate(cert.valid_until)}
								{:else}
									<span class="text-muted-foreground">--</span>
								{/if}
							</Table.Cell>

							<!-- Days Remaining -->
							<Table.Cell>
								<span class={getDaysClass(cert.days_until_expiry)}>
									{getDaysLabel(cert.days_until_expiry)}
								</span>
							</Table.Cell>

							<!-- Auto-Renew -->
							<Table.Cell>
								{#if cert.auto_renew}
									<CheckCircle2 class="h-4 w-4 text-emerald-500" />
								{:else}
									<XCircle class="h-4 w-4 text-muted-foreground/50" />
								{/if}
							</Table.Cell>

							<!-- Actions -->
							<Table.Cell>
								<Button
									variant="ghost"
									size="icon"
									class="h-8 w-8"
									onclick={() => goto(`/domains/${cert.domain_id}?tab=ssl`)}
								>
									<Eye class="h-4 w-4" />
									<span class="sr-only">View</span>
								</Button>
							</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		</div>
	{/if}
</div>
