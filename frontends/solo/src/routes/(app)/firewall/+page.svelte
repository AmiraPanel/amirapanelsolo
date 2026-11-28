<script lang="ts">
	import IpAddress from '$lib/components/security/ip-address.svelte';
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { securityApi } from '$lib/api/security';
	import { pollJob, scanJobsApi } from '$lib/api/scan-jobs';
	import type {
		FirewallStatus,
		FirewallRule,
		Fail2banStatus,
		Fail2banJail,
		VirusScan
	} from '$lib/types';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Select from '$lib/components/ui/select';
	import {
		Shield,
		ShieldCheck,
		ShieldOff,
		Plus,
		Trash2,
		RefreshCw,
		Lock,
		Unlock,
		Search,
		Bug,
		ListFilter,
		AlertTriangle,
		X,
		UserCheck
	} from '@lucide/svelte';

	// ── State ──────────────────────────────────────────────────────────
	let loading = $state(true);
	let firewallStatus = $state<FirewallStatus | null>(null);
	let fail2banStatus = $state<Fail2banStatus | null>(null);

	// Add Rule Dialog
	let addRuleDialogOpen = $state(false);
	let addingRule = $state(false);
	let ruleAction = $state('allow');
	let ruleFrom = $state('any');
	let rulePort = $state('');
	let ruleComment = $state('');

	// Delete Rule Confirmation
	let deleteDialogOpen = $state(false);
	let deletingRuleNumber = $state<number | null>(null);

	// Unban tracking — separate flag per jail+ip to prevent double-click
	let unbanningSet = $state<Set<string>>(new Set());

	// Firewall Toggle
	let toggling = $state(false);
	let toggleConfirmOpen = $state(false);

	async function handleFirewallToggle() {
		const newEnabled = !firewallActive;
		toggling = true;
		try {
			const result = await securityApi.firewallToggle(newEnabled);
			firewallStatus = result;
			toast.success(newEnabled ? 'Firewall enabled' : 'Firewall disabled');
		} catch (err) {
			toast.error('Failed to toggle firewall', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			toggling = false;
			toggleConfirmOpen = false;
		}
	}

	// ── Fail2ban never-ban list ────────────────────────────────────────
	let whitelistIps = $state<string[]>([]);
	let whitelistSystem = $state<string[]>(['127.0.0.1/8', '::1']);
	let whitelistError = $state('');
	let addWhitelistDialogOpen = $state(false);
	let whitelistIp = $state('');
	let addingWhitelist = $state(false);
	let removingWhitelistSet = $state<Set<string>>(new Set());

	async function loadWhitelist() {
		try {
			const r = await securityApi.fail2banWhitelist();
			whitelistIps = r.ips;
			whitelistSystem = r.system;
			whitelistError = '';
		} catch (err) {
			whitelistError = err instanceof Error ? err.message : 'Unknown error';
		}
	}

	function openAddWhitelistDialog() {
		whitelistIp = '';
		addWhitelistDialogOpen = true;
	}

	async function handleAddWhitelist() {
		const ip = whitelistIp.trim();
		if (!ip) {
			toast.error('IP address is required');
			return;
		}
		if (!/^[\da-fA-F.:/]+$/.test(ip)) {
			toast.error('Invalid IP address format');
			return;
		}
		addingWhitelist = true;
		try {
			const r = await securityApi.fail2banWhitelistAdd(ip);
			whitelistIps = r.ips;
			addWhitelistDialogOpen = false;
			toast.success(`${ip} will never be banned`);
			await loadAll();
		} catch (err) {
			toast.error('Failed to add the address', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			addingWhitelist = false;
		}
	}

	async function handleRemoveWhitelist(ip: string) {
		if (removingWhitelistSet.has(ip)) return;
		removingWhitelistSet = new Set([...removingWhitelistSet, ip]);
		try {
			const r = await securityApi.fail2banWhitelistRemove(ip);
			whitelistIps = r.ips;
			toast.success(`${ip} removed from the never-ban list`);
		} catch (err) {
			toast.error(`Failed to remove ${ip}`, {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			const next = new Set(removingWhitelistSet);
			next.delete(ip);
			removingWhitelistSet = next;
		}
	}

	// ClamAV Scan
	let scanPath = $state('/home/');
	let scanning = $state(false);
	let scanResult = $state<VirusScan | null>(null);

	// ── Derived ────────────────────────────────────────────────────────
	let firewallActive = $derived(firewallStatus?.active ?? false);
	let rules = $derived(firewallStatus?.rules ?? []);
	let ruleCount = $derived(rules.length);
	let jails = $derived(fail2banStatus?.jails ?? []);
	let jailCount = $derived(jails.length);
	let totalBannedIps = $derived(
		jails.reduce((sum, j) => sum + j.currently_banned, 0)
	);
	/** Every banned address of every jail, one row each. */
	let allBanned = $derived(
		jails.flatMap((j) => j.banned_ips.map((ip) => ({ jail: j.name, ip })))
	);

	// ── Data Loading ───────────────────────────────────────────────────
	async function loadAll() {
		loading = true;
		try {
			const [fw, f2b] = await Promise.all([
				securityApi.firewallStatus(),
				securityApi.fail2banStatus()
			]);
			firewallStatus = fw;
			fail2banStatus = f2b;
		} catch (err) {
			toast.error('Failed to load security data', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	// Stops polling a running scan when the page is left.
	const pageAlive = new AbortController();

	onMount(() => {
		loadAll();
		loadWhitelist();
		return () => pageAlive.abort();
	});

	// ── Add Rule ───────────────────────────────────────────────────────
	function openAddRuleDialog() {
		ruleAction = 'allow';
		ruleFrom = 'any';
		rulePort = '';
		ruleComment = '';
		addRuleDialogOpen = true;
	}

	async function handleAddRule() {
		if (!ruleFrom.trim()) {
			toast.error('Source IP or "any" is required');
			return;
		}

		addingRule = true;
		try {
			await securityApi.firewallAddRule({
				action: ruleAction,
				from: ruleFrom.trim(),
				port: rulePort.trim() || undefined,
				comment: ruleComment.trim() || undefined
			});
			toast.success('Firewall rule added');
			addRuleDialogOpen = false;
			await loadAll();
		} catch (err) {
			toast.error('Failed to add firewall rule', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			addingRule = false;
		}
	}

	// ── Delete Rule ────────────────────────────────────────────────────
	function openDeleteDialog(ruleNumber: number) {
		deletingRuleNumber = ruleNumber;
		deleteDialogOpen = true;
	}

	async function handleDeleteRule() {
		if (deletingRuleNumber === null) return;

		try {
			await securityApi.firewallDeleteRule(deletingRuleNumber);
			toast.success('Firewall rule deleted');
			await loadAll();
		} catch (err) {
			toast.error('Failed to delete firewall rule', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			deleteDialogOpen = false;
			deletingRuleNumber = null;
		}
	}

	// ── Fail2ban Unban ─────────────────────────────────────────────────
	function unbanKey(jail: string, ip: string): string {
		return `${jail}:${ip}`;
	}

	async function handleUnban(jail: string, ip: string) {
		const key = unbanKey(jail, ip);
		if (unbanningSet.has(key)) return;

		unbanningSet = new Set([...unbanningSet, key]);
		try {
			await securityApi.fail2banUnban(jail, ip);
			toast.success(`Unbanned ${ip} from ${jail}`);
			await loadAll();
		} catch (err) {
			toast.error(`Failed to unban ${ip}`, {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			const next = new Set(unbanningSet);
			next.delete(key);
			unbanningSet = next;
		}
	}

	// ── ClamAV Scan ────────────────────────────────────────────────────
	async function handleScan() {
		if (!scanPath.trim()) {
			toast.error('Directory path is required');
			return;
		}

		scanning = true;
		scanResult = null;
		try {
			// The scan runs in the background; wait for it to finish.
			const started = await securityApi.scanDirectory(scanPath.trim());
			scanResult = started;
			const result = await pollJob(() => scanJobsApi.getScan(started.id), {
				signal: pageAlive.signal,
				onUpdate: (s) => (scanResult = s)
			});
			if (!result) return;
			if (result.status === 'failed') {
				toast.error('ClamAV scan failed', { description: result.output?.split('\n')[0] ?? undefined });
			} else if (result.infected_files > 0) {
				toast.warning(`Scan complete: ${result.infected_files} infected file(s) found`);
			} else {
				toast.success('Scan complete: no threats found');
			}
		} catch (err) {
			toast.error('Failed to run ClamAV scan', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			scanning = false;
		}
	}
</script>

<svelte:head>
	<title>Firewall & Security - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<!-- Page Header -->
	<PageHeader
		title="Firewall & Security"
		description="Manage firewall rules, intrusion prevention, and malware scanning"
	>
		{#snippet actions()}
			<Button variant="outline" onclick={loadAll} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	<!-- ── Summary Cards ─────────────────────────────────────────────── -->
	{#if loading}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
			{#each Array(3) as _, i (i)}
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
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Firewall Status</Card.Title>
					{#if firewallActive}
						<ShieldCheck class="h-4 w-4 text-emerald-500" />
					{:else}
						<ShieldOff class="h-4 w-4 text-red-500" />
					{/if}
				</Card.Header>
				<Card.Content>
					<div class="flex items-center justify-between">
						{#if firewallActive}
							<Badge class="bg-emerald-500/15 text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-400 border-emerald-500/20">
								Active
							</Badge>
						{:else}
							<Badge variant="destructive">Inactive</Badge>
						{/if}
						<Button
							variant={firewallActive ? 'outline' : 'default'}
							size="sm"
							disabled={toggling}
							onclick={() => (toggleConfirmOpen = true)}
						>
							{#if toggling}
								<RefreshCw class="mr-2 h-3 w-3 animate-spin" />
								{firewallActive ? 'Disabling...' : 'Enabling...'}
							{:else if firewallActive}
								<ShieldOff class="mr-2 h-3 w-3" />
								Disable
							{:else}
								<ShieldCheck class="mr-2 h-3 w-3" />
								Enable
							{/if}
						</Button>
					</div>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Active Rules</Card.Title>
					<ListFilter class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold">{ruleCount}</div>
					<p class="text-xs text-muted-foreground">Firewall rules configured</p>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Fail2ban Jails</Card.Title>
					<Lock class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold">{jailCount}</div>
					<p class="text-xs text-muted-foreground">
						{totalBannedIps} IP{totalBannedIps === 1 ? '' : 's'} currently banned
					</p>
				</Card.Content>
			</Card.Root>
		</div>
	{/if}

	<!-- ── Firewall Rules Card ───────────────────────────────────────── -->
	<Card.Root>
		<Card.Header>
			<div class="flex items-center justify-between">
				<div>
					<Card.Title>Firewall Rules</Card.Title>
					<Card.Description>
						Manage UFW firewall rules to control incoming and outgoing traffic.
					</Card.Description>
				</div>
				{#if !loading}
					<Button size="sm" onclick={openAddRuleDialog}>
						<Plus class="mr-2 h-4 w-4" />
						Add Rule
					</Button>
				{/if}
			</div>
		</Card.Header>
		<Card.Content>
			{#if loading}
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head class="w-[60px]">#</Table.Head>
								<Table.Head>To</Table.Head>
								<Table.Head>Action</Table.Head>
								<Table.Head>From</Table.Head>
								<Table.Head>Comment</Table.Head>
								<Table.Head class="w-[80px]">Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each Array(5) as _, i (i)}
								<Table.Row>
									<Table.Cell><Skeleton class="h-4 w-8" /></Table.Cell>
									<Table.Cell><Skeleton class="h-4 w-24" /></Table.Cell>
									<Table.Cell><Skeleton class="h-5 w-16 rounded-full" /></Table.Cell>
									<Table.Cell><Skeleton class="h-4 w-24" /></Table.Cell>
									<Table.Cell><Skeleton class="h-4 w-32" /></Table.Cell>
									<Table.Cell><Skeleton class="h-8 w-8" /></Table.Cell>
								</Table.Row>
							{/each}
						</Table.Body>
					</Table.Root>
				</div>
			{:else if rules.length === 0}
				<EmptyState
					icon={Shield}
					title="No firewall rules"
					description="Add firewall rules to control network access to this server."
				>
					{#snippet actions()}
						<Button onclick={openAddRuleDialog}>
							<Plus class="mr-2 h-4 w-4" />
							Add Rule
						</Button>
					{/snippet}
				</EmptyState>
			{:else}
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head class="w-[60px]">#</Table.Head>
								<Table.Head>To</Table.Head>
								<Table.Head>Action</Table.Head>
								<Table.Head>From</Table.Head>
								<Table.Head>Comment</Table.Head>
								<Table.Head class="w-[80px]">Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each rules as rule (rule.number)}
								<Table.Row>
									<Table.Cell class="font-mono text-sm text-muted-foreground">
										{rule.number}
									</Table.Cell>
									<Table.Cell class="font-medium">
										{rule.to}
										{#if rule.ipv6}<Badge variant="outline" class="ml-1.5 text-[10px] font-normal">IPv6</Badge>{/if}
									</Table.Cell>
									<Table.Cell>
										{#if rule.action.toLowerCase().includes('allow')}
											<Badge class="bg-emerald-500/15 text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-400 border-emerald-500/20">
												{rule.action}
											</Badge>
										{:else if rule.action.toLowerCase().includes('deny') || rule.action.toLowerCase().includes('reject')}
											<Badge variant="destructive">
												{rule.action}
											</Badge>
										{:else}
											<Badge variant="secondary">
												{rule.action}
											</Badge>
										{/if}
									</Table.Cell>
									<Table.Cell class="font-mono text-sm">
										{rule.from}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{rule.comment ?? '--'}
									</Table.Cell>
									<Table.Cell>
										<Button
											variant="ghost"
											size="icon"
											class="h-8 w-8 text-destructive hover:text-destructive"
											onclick={() => openDeleteDialog(rule.number)}
										>
											<Trash2 class="h-4 w-4" />
											<span class="sr-only">Delete rule {rule.number}</span>
										</Button>
									</Table.Cell>
								</Table.Row>
							{/each}
						</Table.Body>
					</Table.Root>
				</div>
			{/if}
		</Card.Content>
	</Card.Root>

	<!-- ── Fail2ban Status Card ──────────────────────────────────────── -->
	<Card.Root>
		<Card.Header>
			<Card.Title>Fail2ban Status</Card.Title>
			<Card.Description>
				Intrusion prevention jails and currently banned IP addresses.
			</Card.Description>
		</Card.Header>
		<Card.Content>
			{#if loading}
				<div class="grid gap-4 sm:grid-cols-2">
					{#each Array(4) as _, i (i)}
						<Skeleton class="h-32 w-full" />
					{/each}
				</div>
			{:else if jails.length === 0}
				<EmptyState
					icon={Lock}
					title="No Fail2ban jails"
					description="Fail2ban is not configured or has no active jails."
				/>
			{:else}
				<div class="grid gap-4 sm:grid-cols-2">
					{#each jails as jail (jail.name)}
						<Card.Root class="border-dashed">
							<Card.Header class="pb-3">
								<div class="flex items-center justify-between">
									<Card.Title class="text-base font-semibold">
										{jail.name}
									</Card.Title>
									{#if jail.currently_banned > 0}
										<Badge variant="destructive">
											{jail.currently_banned} banned
										</Badge>
									{:else}
										<Badge variant="secondary">Clean</Badge>
									{/if}
								</div>
								{#if jail.description}
									<Card.Description>{jail.description}</Card.Description>
								{/if}
							</Card.Header>
							<Card.Content class="space-y-3">
								<div class="flex gap-4 text-sm">
									<div>
										<span class="text-muted-foreground">Currently banned:</span>
										<span class="ml-1 font-medium">{jail.currently_banned}</span>
									</div>
									<div>
										<span class="text-muted-foreground">Total banned:</span>
										<span class="ml-1 font-medium">{jail.total_banned}</span>
									</div>
								</div>

								{#if jail.banned_ips.length > 0}
									<div class="space-y-2">
										<p class="text-sm font-medium">Banned IPs</p>
										<div class="flex flex-wrap gap-2">
											{#each jail.banned_ips as ip (ip)}
												{@const key = unbanKey(jail.name, ip)}
												{@const isUnbanning = unbanningSet.has(key)}
												<div class="flex items-center gap-1 rounded-md border bg-muted/50 px-2 py-1 text-sm font-mono">
													<IpAddress {ip} />
													<Button
														variant="ghost"
														size="icon"
														class="h-5 w-5 ml-1"
														disabled={isUnbanning}
														onclick={() => handleUnban(jail.name, ip)}
													>
														{#if isUnbanning}
															<RefreshCw class="h-3 w-3 animate-spin" />
														{:else}
															<Unlock class="h-3 w-3" />
														{/if}
														<span class="sr-only">Unban {ip}</span>
													</Button>
												</div>
											{/each}
										</div>
									</div>
								{/if}
							</Card.Content>
						</Card.Root>
					{/each}
				</div>
			{/if}
		</Card.Content>
	</Card.Root>

	<!-- ── Fail2ban never-ban list ───────────────────────────────────── -->
	{#if !loading}
		<Card.Root>
			<Card.Header>
				<div class="flex flex-wrap items-start justify-between gap-3">
					<div class="min-w-0">
						<Card.Title>Fail2ban Whitelist</Card.Title>
						<Card.Description>
							Addresses Fail2ban never bans (your office, your home connection, a monitoring
							service). Adding an address that is banned right now lets it in at once.
						</Card.Description>
					</div>
					<Button size="sm" onclick={openAddWhitelistDialog}>
						<Plus class="mr-2 h-4 w-4" />
						Add IP
					</Button>
				</div>
			</Card.Header>
			<Card.Content>
				{#if whitelistError}
					<p class="text-sm text-destructive">The list could not be loaded: {whitelistError}</p>
				{:else}
					<div class="flex flex-wrap gap-2">
						{#each whitelistIps as ip (ip)}
							{@const isRemoving = removingWhitelistSet.has(ip)}
							{@const isSystem = whitelistSystem.includes(ip)}
							<div
								class="flex max-w-full items-center gap-1 rounded-md border px-2.5 py-1.5 font-mono text-sm {isSystem
									? 'border-muted-foreground/20 bg-muted/50'
									: 'border-emerald-200 bg-emerald-50 dark:border-emerald-800 dark:bg-emerald-950/30'}"
							>
								{#if isSystem}
									<Lock class="mr-1 h-3.5 w-3.5 shrink-0 text-muted-foreground" />
									<span class="break-all text-muted-foreground">{ip}</span>
									<Badge variant="outline" class="ml-1 px-1 py-0 text-[10px]">system</Badge>
								{:else}
									<UserCheck class="mr-1 h-3.5 w-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
									<span class="break-all text-emerald-800 dark:text-emerald-300">{ip}</span>
									<Button
										variant="ghost"
										size="icon"
										class="ml-1 h-5 w-5 text-emerald-600 hover:text-red-600 dark:text-emerald-400 dark:hover:text-red-400"
										disabled={isRemoving}
										onclick={() => handleRemoveWhitelist(ip)}
									>
										{#if isRemoving}
											<RefreshCw class="h-3 w-3 animate-spin" />
										{:else}
											<X class="h-3 w-3" />
										{/if}
										<span class="sr-only">Remove {ip} from the never-ban list</span>
									</Button>
								{/if}
							</div>
						{/each}
					</div>
				{/if}
			</Card.Content>
		</Card.Root>
	{/if}

	<!-- ── All Banned IPs ─────────────────────────────────────────────── -->
	{#if !loading && allBanned.length > 0}
		<Card.Root>
			<Card.Header>
				<Card.Title>All Banned IPs</Card.Title>
				<Card.Description>Every address banned right now, across all Fail2ban jails.</Card.Description>
			</Card.Header>
			<Card.Content>
				<div class="overflow-x-auto rounded-md border">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>IP Address</Table.Head>
								<Table.Head>Jail</Table.Head>
								<Table.Head class="w-[80px]">Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each allBanned as entry (`${entry.jail}:${entry.ip}`)}
								{@const isUnbanning = unbanningSet.has(unbanKey(entry.jail, entry.ip))}
								<Table.Row>
									<Table.Cell class="break-all font-mono text-sm">{entry.ip}</Table.Cell>
									<Table.Cell><Badge variant="outline">{entry.jail}</Badge></Table.Cell>
									<Table.Cell>
										<Button
											variant="ghost"
											size="icon"
											class="h-8 w-8"
											disabled={isUnbanning}
											onclick={() => handleUnban(entry.jail, entry.ip)}
										>
											{#if isUnbanning}
												<RefreshCw class="h-4 w-4 animate-spin" />
											{:else}
												<Unlock class="h-4 w-4" />
											{/if}
											<span class="sr-only">Unban {entry.ip}</span>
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

	<!-- ── ClamAV Scan Card ──────────────────────────────────────────── -->
	<Card.Root>
		<Card.Header>
			<Card.Title>ClamAV Malware Scan</Card.Title>
			<Card.Description>
				Scan a directory for malware using ClamAV. Large directories may take several minutes.
			</Card.Description>
		</Card.Header>
		<Card.Content class="space-y-4">
			<div class="flex flex-col gap-3 sm:flex-row">
				<div class="flex-1 space-y-2">
					<Label for="scan-path">Directory Path</Label>
					<Input
						id="scan-path"
						placeholder="/home/"
						bind:value={scanPath}
						disabled={scanning}
					/>
				</div>
				<div class="flex items-end">
					<Button onclick={handleScan} disabled={scanning} class="w-full sm:w-auto">
						{#if scanning}
							<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
							Scanning...
						{:else}
							<Search class="mr-2 h-4 w-4" />
							Scan
						{/if}
					</Button>
				</div>
			</div>

			{#if scanResult && scanResult.status !== 'running'}
				<div class="space-y-3">
					<div class="flex gap-4">
						<div class="flex items-center gap-2 rounded-md border px-3 py-2">
							<Search class="h-4 w-4 text-muted-foreground" />
							<div>
								<p class="text-sm font-medium">{scanResult.scanned_files || 'N/A'}</p>
								<p class="text-xs text-muted-foreground">Files scanned</p>
							</div>
						</div>
						<div class="flex items-center gap-2 rounded-md border px-3 py-2">
							{#if scanResult.infected_files > 0}
								<Bug class="h-4 w-4 text-red-500" />
							{:else}
								<ShieldCheck class="h-4 w-4 text-emerald-500" />
							{/if}
							<div>
								<p class="text-sm font-medium" class:text-red-500={scanResult.infected_files > 0}>
									{scanResult.infected_files}
								</p>
								<p class="text-xs text-muted-foreground">Infected files</p>
							</div>
						</div>
					</div>

					{#if scanResult.infected_files > 0}
						<div class="flex items-center gap-2 rounded-md border border-red-200 bg-red-50 p-3 dark:border-red-900 dark:bg-red-950/50">
							<AlertTriangle class="h-4 w-4 text-red-500 shrink-0" />
							<p class="text-sm text-red-700 dark:text-red-400">
								Infected files were detected. Review the scan output below for details.
							</p>
						</div>
					{/if}

					{#if scanResult.output?.trim()}
						<div class="space-y-2">
							<Label>Scan Output</Label>
							<pre class="max-h-80 overflow-auto rounded-md border bg-muted/50 p-4 text-xs font-mono leading-relaxed">{scanResult.output}</pre>
						</div>
					{:else if scanResult.infected_files === 0}
						<div class="flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50 p-3 dark:border-emerald-900 dark:bg-emerald-950/50">
							<ShieldCheck class="h-4 w-4 text-emerald-500 shrink-0" />
							<p class="text-sm text-emerald-700 dark:text-emerald-400">
								No threats detected. The scanned directory is clean.
							</p>
						</div>
					{/if}
				</div>
			{/if}
		</Card.Content>
	</Card.Root>
</div>

<!-- ── Add Rule Dialog ─────────────────────────────────────────────── -->
<Dialog.Root bind:open={addRuleDialogOpen}>
	<Dialog.Content class="sm:max-w-[425px]">
		<Dialog.Header>
			<Dialog.Title>Add Firewall Rule</Dialog.Title>
			<Dialog.Description>
				Create a new UFW firewall rule to allow or deny traffic.
			</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="space-y-2">
				<Label>Action</Label>
				<Select.Root type="single" bind:value={ruleAction}>
					<Select.Trigger class="w-full" disabled={addingRule}>
						{ruleAction === 'allow' ? 'Allow' : 'Deny'}
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="allow">Allow</Select.Item>
						<Select.Item value="deny">Deny</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>

			<div class="space-y-2">
				<Label for="rule-from">From (Source IP)</Label>
				<Input
					id="rule-from"
					placeholder='IP address or "any"'
					bind:value={ruleFrom}
					disabled={addingRule}
				/>
				<p class="text-xs text-muted-foreground">
					Enter an IP address, CIDR range, or "any" for all sources.
				</p>
			</div>

			<div class="space-y-2">
				<Label for="rule-port">Port (optional)</Label>
				<Input
					id="rule-port"
					placeholder="e.g. 80, 443, 8080:8090"
					bind:value={rulePort}
					disabled={addingRule}
				/>
				<p class="text-xs text-muted-foreground">
					Leave empty to apply to all ports. Supports ranges like 8080:8090.
				</p>
			</div>

			<div class="space-y-2">
				<Label for="rule-comment">Comment (optional)</Label>
				<Input
					id="rule-comment"
					placeholder="e.g. Allow web traffic"
					bind:value={ruleComment}
					disabled={addingRule}
				/>
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (addRuleDialogOpen = false)} disabled={addingRule}>
				Cancel
			</Button>
			<Button onclick={handleAddRule} disabled={addingRule}>
				{#if addingRule}
					Adding...
				{:else}
					Add Rule
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- ── Delete Rule Confirmation ─────────────────────────────────────── -->
<ConfirmDialog
	bind:open={deleteDialogOpen}
	title="Delete Firewall Rule"
	description="Are you sure you want to delete rule #{deletingRuleNumber}? This will immediately affect network access."
	confirmLabel="Delete Rule"
	onConfirm={handleDeleteRule}
/>

<!-- ── Firewall Toggle Confirmation ───────────────────────────────── -->
<ConfirmDialog
	bind:open={toggleConfirmOpen}
	title={firewallActive ? 'Disable Firewall' : 'Enable Firewall'}
	description={firewallActive
		? 'Disabling the firewall will remove all protection. Your server will be exposed to all network traffic. Are you sure?'
		: 'Enable the firewall? Make sure the rules above allow your SSH port (22) and the panel, or you can lock yourself out.'}
	confirmLabel={firewallActive ? 'Disable Firewall' : 'Enable Firewall'}
	onConfirm={handleFirewallToggle}
/>

<!-- ── Add never-ban address ──────────────────────────────────────── -->
<Dialog.Root bind:open={addWhitelistDialogOpen}>
	<Dialog.Content class="sm:max-w-[400px]">
		<Dialog.Header>
			<Dialog.Title>Add IP to Whitelist</Dialog.Title>
			<Dialog.Description>Fail2ban will never ban this address or range.</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-4">
			<div class="space-y-2">
				<Label for="whitelist-ip">IP Address</Label>
				<Input
					id="whitelist-ip"
					placeholder="e.g. 203.0.113.7 or 10.0.0.0/8"
					bind:value={whitelistIp}
					disabled={addingWhitelist}
					onkeydown={(e) => e.key === 'Enter' && handleAddWhitelist()}
				/>
				<p class="text-xs text-muted-foreground">
					A single IPv4 or IPv6 address, or a CIDR range. Only add addresses you control: a
					whitelisted address can guess passwords without ever being banned.
				</p>
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (addWhitelistDialogOpen = false)} disabled={addingWhitelist}>
				Cancel
			</Button>
			<Button onclick={handleAddWhitelist} disabled={addingWhitelist}>
				{#if addingWhitelist}
					<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
					Adding...
				{:else}
					Add
				{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
