<script lang="ts">
	import { toast } from 'svelte-sonner';
	import { goto } from '$app/navigation';
	import {
		AlertTriangle,
		CheckCircle2,
		Clock,
		Link2,
		Link2Off,
		Loader2,
		MoreHorizontal,
		Plus,
		RefreshCw,
		Search,
		Eye
	} from '@lucide/svelte';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Select from '$lib/components/ui/select';
	import * as DropdownMenu from '$lib/components/ui/dropdown-menu';
	import * as Alert from '$lib/components/ui/alert';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Checkbox } from '$lib/components/ui/checkbox';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { relativeTime } from '$lib/utils/format';
	import {
		cloudflareZonesApi as cfApi,
		type CfZonesResponse,
		type CfZoneRow,
		type CfZoneDomain,
		type CfDomainPlan,
		type CfPlanItem
	} from '$lib/api/cloudflare';

	let {
		tokenSet = true
	}: { tokenSet?: boolean } = $props();

	const GREEN = 'border-transparent bg-emerald-500/15 text-emerald-700 dark:text-emerald-400';
	const AMBER = 'border-transparent bg-amber-500/15 text-amber-700 dark:text-amber-400';
	const RED = 'border-transparent bg-red-500/15 text-red-700 dark:text-red-400';
	const GREY = 'border-transparent bg-muted text-muted-foreground';
	const BLUE = 'border-transparent bg-sky-500/15 text-sky-700 dark:text-sky-400';

	function errMsg(err: unknown, fallback: string): string {
		return err instanceof Error && err.message ? err.message : fallback;
	}

	let data = $state<CfZonesResponse | null>(null);
	let loading = $state(true);
	let refreshing = $state(false);
	let loadError = $state<string | null>(null);
	let search = $state('');
	let filter = $state('all');

	const filterLabels: Record<string, string> = {
		all: 'All zones',
		with_domains: 'With panel domains',
		linked: 'Linked',
		unlinked: 'Panel domains not linked',
		ns_pending: 'Nameservers not set',
		read_only: 'Token cannot edit DNS'
	};

	async function load(refresh = false) {
		if (refresh) refreshing = true;
		else loading = true;
		loadError = null;
		try {
			data = await cfApi.zones(refresh);
		} catch (err) {
			loadError = errMsg(err, 'Failed to load Cloudflare zones');
		} finally {
			loading = false;
			refreshing = false;
		}
	}

	$effect(() => {
		// Reload when the token is set or removed.
		void tokenSet;
		if (tokenSet) load();
		else {
			data = null;
			loading = false;
		}
	});

	let zones = $derived.by(() => {
		const all = data?.zones ?? [];
		const q = search.trim().toLowerCase();
		return all.filter((z) => {
			if (
				q &&
				!z.name.includes(q) &&
				!z.domains.some((d) => d.domain.includes(q) || (d.owner ?? '').toLowerCase().includes(q))
			)
				return false;
			switch (filter) {
				case 'with_domains':
					return z.domains.length > 0;
				case 'linked':
					return z.linked;
				case 'unlinked':
					return z.domains.some((d) => !d.linked);
				case 'ns_pending':
					return !z.ns_ok;
				case 'read_only':
					return !z.can_edit_dns;
				default:
					return true;
			}
		});
	});

	let stats = $derived.by(() => {
		const all = data?.zones ?? [];
		return {
			total: all.length,
			linked: all.filter((z) => z.linked).length,
			withDomains: all.filter((z) => z.domains.length > 0).length,
			pending: all.filter((z) => !z.ns_ok).length
		};
	});

	// ── Link / preview / apply ─────────────────────────────────────────
	let linkOpen = $state(false);
	let linkZone = $state<CfZoneRow | null>(null);
	let linkSelection = $state<Set<string>>(new Set());
	let previewing = $state(false);
	let plans = $state<CfDomainPlan[] | null>(null);
	let applying = $state(false);
	// Names whose conflicting records (e.g. registrar parking) the user ticked to replace.
	let replaceNames = $state<Set<string>>(new Set());

	function toggleReplace(name: string, on: boolean) {
		const next = new Set(replaceNames);
		if (on) next.add(name);
		else next.delete(name);
		replaceNames = next;
	}

	function linkable(d: CfZoneDomain) {
		return !d.linked_elsewhere;
	}

	function openLink(zone: CfZoneRow, onlyDomain?: CfZoneDomain) {
		linkZone = zone;
		plans = null;
		const ids = onlyDomain
			? [onlyDomain.domain_id]
			: zone.domains.filter((d) => linkable(d) && !d.linked).map((d) => d.domain_id);
		linkSelection = new Set(ids);
		linkOpen = true;
		// Preview straight away when the choice is obvious.
		if (onlyDomain) runPreview();
	}

	function toggleDomain(id: string, on: boolean) {
		const next = new Set(linkSelection);
		if (on) next.add(id);
		else next.delete(id);
		linkSelection = next;
		plans = null;
	}

	async function runPreview() {
		if (!linkZone || linkSelection.size === 0) return;
		previewing = true;
		plans = null;
		replaceNames = new Set();
		try {
			plans = await cfApi.preview(linkZone.id, [...linkSelection]);
		} catch (err) {
			toast.error(errMsg(err, 'Preview failed'));
		} finally {
			previewing = false;
		}
	}

	async function runApply() {
		if (!linkZone || !plans) return;
		applying = true;
		try {
			const out = await cfApi.apply(
				linkZone.id,
				plans.map((p) => p.domain_id),
				[...replaceNames]
			);
			for (const o of out) {
				const parts = [
					o.created.length && `${o.created.length} created`,
					o.adopted.length && `${o.adopted.length} adopted`,
					o.updated.length && `${o.updated.length} updated`,
					o.replaced.length && `${o.replaced.length} replaced`,
					o.in_sync && `${o.in_sync} already in sync`
				].filter(Boolean);
				toast.success(`${o.domain}: ${parts.join(', ') || 'nothing to change'}`);
				if (o.conflicts.length)
					toast.warning(`${o.domain}: ${o.conflicts.length} left unchanged (Cloudflare has other records there)`);
				for (const f of o.failed) toast.error(`${o.domain}: ${f}`);
			}
			linkOpen = false;
			await load(true);
		} catch (err) {
			toast.error(errMsg(err, 'Linking failed'));
		} finally {
			applying = false;
		}
	}

	// ── Unlink ─────────────────────────────────────────────────────────
	let unlinkOpen = $state(false);
	let unlinkTarget = $state<CfZoneDomain | null>(null);
	function askUnlink(d: CfZoneDomain) {
		unlinkTarget = d;
		unlinkOpen = true;
	}
	async function doUnlink() {
		if (!unlinkTarget) return;
		try {
			await cfApi.unlink(unlinkTarget.domain_id);
			toast.success(`${unlinkTarget.domain} is no longer synced to Cloudflare`);
			await load(true);
		} catch (err) {
			toast.error(errMsg(err, 'Unlink failed'));
			throw err;
		}
	}

	function createDomainUnder(zone: CfZoneRow) {
		goto(`/domains?new=${encodeURIComponent(zone.name)}`);
	}

	// ── Plan display ───────────────────────────────────────────────────
	const actionMeta: Record<string, { label: string; cls: string }> = {
		create: { label: 'Create', cls: GREEN },
		adopt: { label: 'Adopt', cls: BLUE },
		update: { label: 'Update', cls: AMBER },
		in_sync: { label: 'In sync', cls: GREY },
		conflict: { label: 'Left unchanged', cls: RED },
		replace: { label: 'Replace', cls: AMBER },
		skip: { label: 'Skipped', cls: GREY }
	};

	function itemDetail(i: CfPlanItem): string {
		switch (i.action) {
			case 'update':
				return `Cloudflare now: ${i.current}`;
			case 'conflict':
				return `Cloudflare has ${i.existing.join(', ')}${i.parking ? ` (${i.parking})` : ''}`;
			case 'replace':
				return `Deletes ${i.replaces.join(', ')} at Cloudflare`;
			case 'skip':
				return i.reason;
			case 'adopt':
				return 'Already in Cloudflare with this content';
			default:
				return '';
		}
	}

	function recordText(i: CfPlanItem): string {
		const r = i.record;
		const prio = r.record_type === 'MX' && r.priority != null ? `${r.priority} ` : '';
		return `${prio}${r.content}`;
	}

	let applyable = $derived(
		replaceNames.size > 0 ||
			(plans ?? []).some((p) => p.summary.create + p.summary.adopt + p.summary.update > 0 || !p.linked)
	);
</script>

{#if !tokenSet}
	<Card.Root>
		<Card.Content class="py-8 text-center text-sm text-muted-foreground">
			No Cloudflare token yet. Add one under
			<a class="underline" href="/admin/settings">Settings → DNS → Global Cloudflare Token</a>, or open the
			<strong>Token</strong> tab for a guided setup.
		</Card.Content>
	</Card.Root>
{:else if loading}
	<div class="space-y-3">
		<Skeleton class="h-10 w-full" />
		<Skeleton class="h-64 w-full" />
	</div>
{:else if loadError}
	<Alert.Root variant="destructive">
		<AlertTriangle class="h-4 w-4" />
		<Alert.Title>Could not load zones</Alert.Title>
		<Alert.Description>{loadError}</Alert.Description>
	</Alert.Root>
{:else if data?.error}
	<Alert.Root variant="destructive">
		<AlertTriangle class="h-4 w-4" />
		<Alert.Title>{data.error.ip_blocked ? 'Blocked by the token’s IP allowlist (error 9109)' : 'Cloudflare refused the request'}</Alert.Title>
		<Alert.Description>
			<p>{data.error.message}</p>
			{#if data.error.ip_blocked}
				<p class="mt-2">
					Cloudflare saw this server as <code class="font-mono">{data.error.blocked_ip ?? 'unknown'}</code>.
					Add BOTH this server’s IPv4 and IPv6 addresses to the token’s Client IP Address Filtering (the
					<strong>Token</strong> tab shows them), or remove the filter.
				</p>
			{/if}
			<Button class="mt-3" size="sm" variant="outline" onclick={() => load(true)}>
				<RefreshCw class="mr-2 h-4 w-4" />Try again
			</Button>
		</Alert.Description>
	</Alert.Root>
{:else if data}
	<div class="space-y-4">
		<div class="grid gap-3 sm:grid-cols-4">
			<div class="rounded-lg border p-3">
				<div class="text-xs text-muted-foreground">Zones</div>
				<div class="text-2xl font-semibold">{stats.total}</div>
			</div>
			<div class="rounded-lg border p-3">
				<div class="text-xs text-muted-foreground">With panel domains</div>
				<div class="text-2xl font-semibold">{stats.withDomains}</div>
			</div>
			<div class="rounded-lg border p-3">
				<div class="text-xs text-muted-foreground">Linked</div>
				<div class="text-2xl font-semibold">{stats.linked}</div>
			</div>
			<div class="rounded-lg border p-3">
				<div class="text-xs text-muted-foreground">Nameservers not set</div>
				<div class="text-2xl font-semibold">{stats.pending}</div>
			</div>
		</div>

		<div class="flex flex-wrap items-center gap-2">
			<div class="relative min-w-[220px] flex-1">
				<Search class="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
				<Input class="pl-8" placeholder="Search zones or domains" bind:value={search} />
			</div>
			<Select.Root type="single" bind:value={filter}>
				<Select.Trigger class="w-[220px]">{filterLabels[filter]}</Select.Trigger>
				<Select.Content>
					{#each Object.entries(filterLabels) as [value, label] (value)}
						<Select.Item {value}>{label}</Select.Item>
					{/each}
				</Select.Content>
			</Select.Root>
			<Button variant="outline" onclick={() => load(true)} disabled={refreshing}>
				<RefreshCw class="mr-2 h-4 w-4 {refreshing ? 'animate-spin' : ''}" />Refresh
			</Button>
		</div>

		<div class="rounded-md border">
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Zone</Table.Head>
						<Table.Head>Nameservers</Table.Head>
						<Table.Head>Panel domains</Table.Head>
						<Table.Head>Last sync</Table.Head>
						<Table.Head class="text-right">Records</Table.Head>
						<Table.Head class="w-10"></Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each zones as zone (zone.id)}
						<Table.Row>
							<Table.Cell>
								<div class="font-medium">{zone.name}</div>
								<div class="mt-1 flex flex-wrap gap-1">
									<Badge variant="outline" class="text-[10px]">{zone.plan || 'Unknown plan'}</Badge>
									{#if zone.status !== 'active'}
										<Badge class="{AMBER} text-[10px]">{zone.status}</Badge>
									{/if}
									{#if zone.paused}
										<Badge class="{AMBER} text-[10px]">paused</Badge>
									{/if}
									{#if zone.zone_type !== 'full'}
										<Badge class="{GREY} text-[10px]">{zone.zone_type} setup</Badge>
									{/if}
									{#if !zone.can_edit_dns}
										<Badge class="{RED} text-[10px]">read-only token</Badge>
									{/if}
								</div>
							</Table.Cell>
							<Table.Cell>
								{#if zone.ns_ok}
									<span class="inline-flex items-center gap-1 text-sm text-emerald-700 dark:text-emerald-400" title={zone.name_servers.join(', ')}>
										<CheckCircle2 class="h-4 w-4" />OK
									</span>
								{:else}
									<span class="inline-flex items-center gap-1 text-sm text-amber-700 dark:text-amber-400" title="Set the domain’s nameservers at the registrar to: {zone.name_servers.join(', ')}">
										<Clock class="h-4 w-4" />Not set
									</span>
									<div class="text-xs text-muted-foreground">{zone.name_servers.join(', ')}</div>
								{/if}
							</Table.Cell>
							<Table.Cell>
								{#if zone.domains.length === 0}
									<span class="text-sm text-muted-foreground">None</span>
								{:else}
									<div class="flex flex-col gap-1">
										{#each zone.domains as d (d.domain_id)}
											<div class="flex flex-wrap items-center gap-1.5 text-sm">
												<span>{d.domain}</span>
												{#if d.linked}
													<Badge class={d.sync_status === 'error' ? AMBER : GREEN} title={d.last_sync_error ?? ''}>
														{d.sync_status === 'error' ? 'linked, needs attention' : 'linked'}
													</Badge>
												{:else if d.linked_elsewhere}
													<Badge class={GREY}>linked to another {d.linked_elsewhere}</Badge>
												{:else}
													<Badge variant="outline">not linked</Badge>
												{/if}
												{#if d.owner}
													<span class="text-xs text-muted-foreground">({d.owner})</span>
												{/if}
											</div>
										{/each}
									</div>
								{/if}
							</Table.Cell>
							<Table.Cell class="text-sm text-muted-foreground">
								{zone.last_sync_at ? relativeTime(zone.last_sync_at) : '—'}
							</Table.Cell>
							<Table.Cell class="text-right text-sm">
								<span title="Managed by the panel / total in the zone">
									{zone.managed_records} / {zone.record_count ?? '—'}
								</span>
							</Table.Cell>
							<Table.Cell>
								<DropdownMenu.Root>
									<DropdownMenu.Trigger>
										{#snippet child({ props })}
											<Button {...props} variant="ghost" size="icon" aria-label="Zone actions">
												<MoreHorizontal class="h-4 w-4" />
											</Button>
										{/snippet}
									</DropdownMenu.Trigger>
									<DropdownMenu.Content align="end">
										{#if zone.domains.some((d) => !d.linked && linkable(d))}
											<DropdownMenu.Item onclick={() => openLink(zone)}>
												<Link2 class="mr-2 h-4 w-4" />Link…
											</DropdownMenu.Item>
										{/if}
										{#each zone.domains.filter((d) => d.linked) as d (d.domain_id)}
											<DropdownMenu.Item onclick={() => openLink(zone, d)}>
												<Eye class="mr-2 h-4 w-4" />Preview sync: {d.domain}
											</DropdownMenu.Item>
										{/each}
										<DropdownMenu.Item onclick={() => createDomainUnder(zone)}>
											<Plus class="mr-2 h-4 w-4" />Create a domain in this zone
										</DropdownMenu.Item>
										{#each zone.domains.filter((d) => d.linked) as d (d.domain_id)}
											<DropdownMenu.Item class="text-destructive" onclick={() => askUnlink(d)}>
												<Link2Off class="mr-2 h-4 w-4" />Unlink {d.domain}
											</DropdownMenu.Item>
										{/each}
									</DropdownMenu.Content>
								</DropdownMenu.Root>
							</Table.Cell>
						</Table.Row>
					{:else}
						<Table.Row>
							<Table.Cell colspan={6} class="py-8 text-center text-sm text-muted-foreground">
								{data.zones.length === 0 ? 'The token reaches no zones.' : 'No zone matches.'}
							</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		</div>
		<p class="text-xs text-muted-foreground">
			Linking writes the panel’s DNS records into the zone: records Cloudflare already has are adopted,
			names that hold something else are left unchanged. Unlinking only stops syncing — nothing is deleted in
			Cloudflare.
			{#if !data.counts_complete}Record counts are shown for zones with panel domains only.{/if}
			{#if data.fetched_at}Zone list from {relativeTime(data.fetched_at)}.{/if}
		</p>
	</div>
{/if}

<!-- Link / preview dialog -->
<Dialog.Root bind:open={linkOpen}>
	<Dialog.Content class="max-h-[90vh] overflow-y-auto sm:max-w-[860px]">
		<Dialog.Header>
			<Dialog.Title>Link to {linkZone?.name}</Dialog.Title>
			<Dialog.Description>
				Choose the panel domains whose DNS should sync to this Cloudflare zone, preview what changes, then apply.
			</Dialog.Description>
		</Dialog.Header>
		{#if linkZone}
			<div class="space-y-2">
				{#each linkZone.domains as d (d.domain_id)}
					<label class="flex items-center gap-2 text-sm {linkable(d) ? 'cursor-pointer' : 'opacity-60'}">
						<Checkbox
							checked={linkSelection.has(d.domain_id)}
							disabled={!linkable(d) || previewing || applying}
							onCheckedChange={(c) => toggleDomain(d.domain_id, c === true)}
						/>
						<span>{d.domain}</span>
						{#if d.linked}<Badge class={GREEN}>linked</Badge>{/if}
						{#if d.linked_elsewhere}<Badge class={GREY}>linked to another {d.linked_elsewhere} — unlink it first</Badge>{/if}
						{#if d.owner}<span class="text-xs text-muted-foreground">({d.owner})</span>{/if}
					</label>
				{/each}
				<button
					type="button"
					class="inline-flex items-center gap-1 text-sm text-primary underline-offset-2 hover:underline"
					onclick={() => linkZone && createDomainUnder(linkZone)}
				>
					<Plus class="h-3.5 w-3.5" />Create another domain in {linkZone.name} first
				</button>
			</div>

			{#if previewing}
				<div class="flex items-center gap-2 py-6 text-sm text-muted-foreground">
					<Loader2 class="h-4 w-4 animate-spin" />Comparing with Cloudflare…
				</div>
			{:else if plans}
				<div class="min-w-0 space-y-4">
					{#each plans as p (p.domain_id)}
						<div class="rounded-md border">
							<div class="flex flex-wrap items-center gap-2 border-b px-3 py-2 text-sm">
								<span class="font-medium">{p.domain}</span>
								<span class="text-muted-foreground">{p.linked ? 'already linked' : 'will be linked'} · {p.token_source} token</span>
								<span class="ml-auto flex flex-wrap gap-1">
									{#each Object.entries(p.summary) as [k, n] (k)}
										{#if n > 0}<Badge class={actionMeta[k].cls}>{n} {actionMeta[k].label.toLowerCase()}</Badge>{/if}
									{/each}
								</span>
							</div>
							<div class="overflow-x-auto">
							<Table.Root>
								<Table.Body>
									{#each p.items as i, idx (idx)}
										<Table.Row>
											<Table.Cell class="w-32"><Badge class={actionMeta[i.action].cls}>{actionMeta[i.action].label}</Badge></Table.Cell>
											<Table.Cell class="font-mono text-xs">{i.record.record_type}</Table.Cell>
											<Table.Cell class="max-w-[200px] truncate font-mono text-xs" title={i.record.name}>{i.record.name}</Table.Cell>
											<Table.Cell class="max-w-[220px] truncate font-mono text-xs" title={recordText(i)}>{recordText(i)}</Table.Cell>
											<Table.Cell class="min-w-[200px] whitespace-normal text-xs text-muted-foreground">
												{itemDetail(i)}
												{#if i.action === 'conflict' && i.replaceable}
													<label class="mt-1 flex cursor-pointer items-center gap-2 text-foreground">
														<Checkbox
															checked={replaceNames.has(i.record.name)}
															disabled={applying}
															onCheckedChange={(c) => toggleReplace(i.record.name, c === true)}
														/>
														Replace with the panel's record
													</label>
												{/if}
											</Table.Cell>
										</Table.Row>
									{:else}
										<Table.Row><Table.Cell class="text-sm text-muted-foreground">The domain has no DNS records in the panel.</Table.Cell></Table.Row>
									{/each}
								</Table.Body>
							</Table.Root>
							</div>
						</div>
					{/each}
				</div>
			{/if}
		{/if}
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (linkOpen = false)} disabled={applying}>Cancel</Button>
			{#if !plans}
				<Button onclick={runPreview} disabled={previewing || linkSelection.size === 0}>
					{#if previewing}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{/if}Preview sync
				</Button>
			{:else}
				<Button onclick={runApply} disabled={applying || !applyable}>
					{#if applying}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{/if}
					{plans.some((p) => !p.linked) ? 'Link and apply' : 'Apply'}
				</Button>
			{/if}
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<ConfirmDialog
	bind:open={unlinkOpen}
	title="Stop syncing {unlinkTarget?.domain ?? ''}?"
	description="The panel stops writing this domain’s DNS to Cloudflare. Nothing is deleted in Cloudflare: its records stay exactly as they are."
	confirmLabel="Unlink"
	onConfirm={doUnlink}
/>
