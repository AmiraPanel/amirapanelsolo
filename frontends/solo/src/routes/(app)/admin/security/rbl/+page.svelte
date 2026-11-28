<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { securityApi } from '$lib/api/security';
	import type { RblCheck, RblVerdict } from '$lib/types';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Input } from '$lib/components/ui/input';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import {
		MailWarning,
		RefreshCw,
		Play,
		CheckCircle,
		XCircle,
		AlertTriangle,
		HelpCircle,
		Search,
		ExternalLink
	} from '@lucide/svelte';

	type Listing = NonNullable<RblVerdict['listings']>[number];

	let loading = $state(true);
	let running = $state(false);
	/** Public IPs the server is checked under (configured or detected). */
	let serverIps = $state<string[]>([]);
	/** Latest check of each server IP (one card each). */
	let latest = $state<RblVerdict[]>([]);
	let history = $state<RblCheck[]>([]);

	/** A stored result whose lookup failed: not checked, which is not "clean". */
	function lookupFailed(l: { listed: boolean; detail: string | null }): boolean {
		return !l.listed && !!l.detail && l.detail.startsWith('lookup error');
	}

	function failedCount(v: RblVerdict): number {
		return (v.listings ?? []).filter((l) => l.failed).length;
	}

	async function loadAll() {
		loading = true;
		try {
			const [status, historyRes] = await Promise.all([
				securityApi.rblStatus(),
				securityApi.rblHistory()
			]);
			serverIps = status.server_ips;
			latest = status.checks;
			history = historyRes;
		} catch (err) {
			toast.error('Failed to load RBL data', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	async function runCheck() {
		running = true;
		try {
			const results = await securityApi.runRblCheck();
			const listed = results.filter((r) => r.listed_count > 0);
			const unchecked = results.reduce(
				(sum, r) => sum + r.listings.filter((l) => lookupFailed(l)).length,
				0
			);
			if (listed.length > 0) {
				toast.warning(
					`Listed: ${listed.map((r) => `${r.ip_address} on ${r.listed_count} list(s)`).join(', ')}`
				);
			} else if (unchecked > 0) {
				toast.warning(`Not listed where checked, but ${unchecked} lookup(s) failed`);
			} else {
				toast.success(
					`Not listed on any blacklist (${results.map((r) => r.ip_address).join(', ')})`
				);
			}
			await loadAll();
		} catch (err) {
			toast.error('Failed to run RBL check', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			running = false;
		}
	}

	/** Check any IP (not stored). */
	let lookupIp = $state('');
	let lookingUp = $state(false);
	let lookup = $state<RblVerdict | null>(null);

	async function runLookup(e?: Event) {
		e?.preventDefault();
		const ip = lookupIp.trim();
		if (!ip) return;
		lookingUp = true;
		lookup = null;
		try {
			lookup = await securityApi.rblLookup(ip);
		} catch (err) {
			toast.error('Lookup failed', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			lookingUp = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	function formatDate(d: string | null): string {
		return d ? new Date(d).toLocaleString() : '';
	}
</script>

{#snippet listingRow(listing: Listing)}
	<div class="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2">
		<span class="break-all text-sm font-medium">{listing.provider}</span>
		<div class="flex min-w-0 flex-wrap items-center gap-2">
			{#if listing.listed}
				<XCircle class="h-4 w-4 text-red-500" />
				<Badge variant="destructive">Listed</Badge>
				{#if listing.detail}
					<span class="text-xs text-muted-foreground">{listing.detail}</span>
				{/if}
				{#if listing.delist_url}
					<a
						href={listing.delist_url}
						target="_blank"
						rel="noopener noreferrer"
						class="inline-flex items-center gap-1 text-xs text-primary underline-offset-2 hover:underline"
					>
						Request removal <ExternalLink class="h-3 w-3" />
					</a>
				{/if}
			{:else if listing.failed}
				<HelpCircle class="h-4 w-4 shrink-0 text-yellow-500" />
				<Badge class="border-yellow-500/20 bg-yellow-500/15 text-yellow-700 dark:text-yellow-400">
					Not checked
				</Badge>
				<span class="max-w-[16rem] truncate text-xs text-muted-foreground" title={listing.detail ?? ''}
					>{listing.detail}</span
				>
			{:else}
				<CheckCircle class="h-4 w-4 text-emerald-500" />
				<Badge class="border-emerald-500/20 bg-emerald-500/15 text-emerald-700 dark:text-emerald-400">
					Clean
				</Badge>
			{/if}
		</div>
	</div>
{/snippet}

{#snippet verdictBadge(v: RblVerdict)}
	{#if v.verdict === 'listed'}
		<div class="flex items-center gap-2">
			<XCircle class="h-6 w-6 text-red-500" />
			<Badge variant="destructive" class="px-3 py-1 text-base">
				Listed on {v.listed_count} / {v.total_lists}
			</Badge>
		</div>
	{:else if v.verdict === 'clean' && failedCount(v) === 0}
		<div class="flex items-center gap-2">
			<CheckCircle class="h-6 w-6 text-emerald-500" />
			<Badge class="border-emerald-500/20 bg-emerald-500/15 px-3 py-1 text-base text-emerald-700 dark:text-emerald-400">
				Clean
			</Badge>
		</div>
	{:else if v.verdict === 'clean'}
		<div class="flex items-center gap-2">
			<HelpCircle class="h-6 w-6 text-yellow-500" />
			<Badge class="border-yellow-500/20 bg-yellow-500/15 px-3 py-1 text-base text-yellow-700 dark:text-yellow-400">
				Not listed on {v.total_lists} checked, {failedCount(v)} failed
			</Badge>
		</div>
	{:else}
		<div class="flex items-center gap-2">
			<HelpCircle class="h-6 w-6 text-yellow-500" />
			<Badge class="border-yellow-500/20 bg-yellow-500/15 px-3 py-1 text-base text-yellow-700 dark:text-yellow-400">
				{v.verdict === 'never' ? 'Not checked yet' : 'Could not check'}
			</Badge>
		</div>
	{/if}
{/snippet}

<svelte:head>
	<title>RBL Monitor - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader title="RBL Monitor" description="Monitor your server IPs against real-time blackhole lists">
		{#snippet actions()}
			<Button variant="outline" onclick={loadAll} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
			<Button onclick={runCheck} disabled={running || (!loading && serverIps.length === 0)}>
				{#if running}
					<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
					Checking...
				{:else}
					<Play class="mr-2 h-4 w-4" />
					Run Check
				{/if}
			</Button>
		{/snippet}
	</PageHeader>

	{#if loading}
		<Skeleton class="h-32 w-full" />
		<Skeleton class="h-64 w-full" />
	{:else if serverIps.length === 0}
		<EmptyState
			icon={MailWarning}
			title="No public IP address found"
			description="This server has no public IP configured or detected (a server behind NAT sends from its router's address). Set security.server_ips in /opt/amira-solo/config/solo.toml to check it against blacklists, or use Check any IP below."
		/>
	{:else}
		<p class="text-sm text-muted-foreground">
			Found automatically — this server's public IPs, checked every 6 hours:
			<span class="break-all font-mono">{serverIps.join(', ')}</span>
		</p>

		{#each latest as check (check.ip_address)}
			<Card.Root data-testid="rbl-result">
				<Card.Header>
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div class="min-w-0">
							<Card.Title class="break-all"
								>RBL Status for <span class="font-mono">{check.ip_address}</span></Card.Title
							>
							<Card.Description>
								{#if check.checked_at}
									Checked at {formatDate(check.checked_at)}
								{:else}
									Not checked yet — run a check.
								{/if}
							</Card.Description>
						</div>
						{@render verdictBadge(check)}
					</div>
				</Card.Header>
				{#if check.listings && check.listings.length > 0}
					<Card.Content>
						{#if check.verdict === 'listed'}
							<div
								class="mb-4 flex items-center gap-2 rounded-md border border-red-200 bg-red-50 p-3 dark:border-red-900 dark:bg-red-950/50"
							>
								<AlertTriangle class="h-4 w-4 shrink-0 text-red-500" />
								<p class="text-sm text-red-700 dark:text-red-400">
									This IP is listed on one or more blackhole lists. Mail from it may be refused or
									go to spam. Fix the cause first (a hacked mailbox or site), then use "Request
									removal".
								</p>
							</div>
						{/if}
						<div class="space-y-2">
							{#each check.listings as listing (listing.provider)}
								{@render listingRow(listing)}
							{/each}
						</div>
					</Card.Content>
				{/if}
			</Card.Root>
		{/each}

		<!-- History -->
		{#if history.length > 0}
			<Card.Root>
				<Card.Header>
					<Card.Title>Check History</Card.Title>
				</Card.Header>
				<Card.Content>
					<div class="overflow-x-auto rounded-md border">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Date</Table.Head>
									<Table.Head>IP</Table.Head>
									<Table.Head>Lists Checked</Table.Head>
									<Table.Head>Listed On</Table.Head>
									<Table.Head>Status</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each history as check (check.id)}
									{@const failed = check.listings.filter((l) => lookupFailed(l)).length}
									<Table.Row>
										<Table.Cell class="whitespace-nowrap text-sm">
											{formatDate(check.checked_at)}
										</Table.Cell>
										<Table.Cell class="font-mono text-sm">{check.ip_address}</Table.Cell>
										<Table.Cell>{check.total_lists}</Table.Cell>
										<Table.Cell class={check.listed_count > 0 ? 'text-red-500' : ''}>
											{check.listed_count}
										</Table.Cell>
										<Table.Cell>
											{#if check.listed_count > 0}
												<Badge variant="destructive">Listed</Badge>
											{:else if failed === 0}
												<Badge class="border-emerald-500/20 bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
													>Clean</Badge
												>
											{:else}
												<Badge class="border-yellow-500/20 bg-yellow-500/15 text-yellow-700 dark:text-yellow-400">
													{failed} lookup(s) failed
												</Badge>
											{/if}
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

	<Card.Root>
		<Card.Header>
			<Card.Title>Check any IP</Card.Title>
			<Card.Description>
				A sender's, a relay's or another server's public IP. The result is not stored.
			</Card.Description>
		</Card.Header>
		<Card.Content class="space-y-3">
			<form class="flex flex-col gap-2 sm:flex-row" onsubmit={runLookup}>
				<Input
					bind:value={lookupIp}
					placeholder="e.g. 203.0.113.10 or 2606:4700::1111"
					class="font-mono sm:max-w-xs"
					aria-label="IP address to check"
				/>
				<Button type="submit" variant="outline" disabled={lookingUp || !lookupIp.trim()}>
					{#if lookingUp}
						<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
					{:else}
						<Search class="mr-2 h-4 w-4" />
					{/if}
					Check
				</Button>
			</form>
			{#if lookup}
				<div class="flex flex-wrap items-center justify-between gap-2">
					<span class="break-all font-mono text-sm">{lookup.ip_address}</span>
					{@render verdictBadge(lookup)}
				</div>
				<div class="space-y-2">
					{#each lookup.listings ?? [] as listing (listing.provider)}
						{@render listingRow(listing)}
					{/each}
				</div>
			{/if}
		</Card.Content>
	</Card.Root>
</div>
