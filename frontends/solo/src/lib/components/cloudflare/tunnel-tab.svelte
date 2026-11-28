<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		AlertTriangle,
		CheckCircle2,
		Cloud,
		ExternalLink,
		Globe,
		KeyRound,
		Loader2,
		Lock,
		LockOpen,
		Plus,
		RefreshCw,
		RotateCw,
		ShieldAlert,
		Trash2,
		X
	} from '@lucide/svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import * as Alert from '$lib/components/ui/alert';
	import * as AlertDialog from '$lib/components/ui/alert-dialog';
	import * as Card from '$lib/components/ui/card';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Select from '$lib/components/ui/select';
	import * as Table from '$lib/components/ui/table';
	import * as Tooltip from '$lib/components/ui/tooltip';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { Checkbox } from '$lib/components/ui/checkbox';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Switch } from '$lib/components/ui/switch';
	import { relativeTime } from '$lib/utils/format';
	import {
		cloudflareZeroTrustApi as zt,
		type DnsState,
		type RouteKind,
		type RouteOrigin,
		type RoutePreview,
		type RouteRequest,
		type TunnelHealth,
		type TunnelOnlyPreview,
		type ZtPermission,
		type ZtRouteCandidate,
		type ZtRoutes,
		type ZtStatus
	} from '$lib/api/cloudflare-zero-trust';

	/** Where Solo configures its global Cloudflare API token (Settings → DNS tab). */
	const SETTINGS_HREF = '/admin/settings';

	function errMsg(err: unknown, fallback: string): string {
		return err instanceof Error && err.message ? err.message : fallback;
	}

	// ---------------------------------------------------------------- state
	let status = $state<ZtStatus | null>(null);
	let statusLoading = $state(true);
	let statusError = $state<string | null>(null);

	let routesData = $state<ZtRoutes | null>(null);
	let routesLoading = $state(false);
	let routesError = $state<string | null>(null);

	let tunnelOnly = $state<TunnelOnlyPreview | null>(null);
	let tunnelOnlyLoading = $state(false);
	let tunnelOnlyError = $state<string | null>(null);

	/** Notes from the last action (what the backend did), shown until dismissed. */
	let lastNotes = $state<{ title: string; notes: string[] } | null>(null);

	let tunnel = $derived(status?.tunnel ?? null);
	let tokenConfigured = $derived(status?.token.configured ?? false);
	let permWarnings = $derived.by(() => {
		const p = status?.permissions;
		if (!p) return [] as { label: string; perm: ZtPermission }[];
		const out: { label: string; perm: ZtPermission }[] = [];
		if (!p.tunnel.ok) out.push({ label: 'Cloudflare Tunnel', perm: p.tunnel });
		if (!p.dns.ok) out.push({ label: 'DNS', perm: p.dns });
		return out;
	});
	let tunnelPermOk = $derived(status?.permissions?.tunnel.ok ?? false);

	// ---------------------------------------------------------------- loading
	onMount(() => {
		loadAll();
	});

	async function loadAll() {
		await loadStatus();
		if (status?.tunnel) await Promise.all([loadRoutes(), loadTunnelOnly()]);
	}

	async function loadStatus() {
		try {
			status = await zt.status();
			statusError = null;
			prefillCreateForm();
		} catch (err) {
			statusError = errMsg(err, 'Could not load the Cloudflare status');
			toast.error('Could not load the Cloudflare status', { description: statusError });
		} finally {
			statusLoading = false;
		}
	}

	async function loadRoutes() {
		routesLoading = true;
		try {
			routesData = await zt.routes();
			routesError = null;
		} catch (err) {
			routesError = errMsg(err, 'Could not load the hostnames');
			toast.error('Could not load the hostnames', { description: routesError });
		} finally {
			routesLoading = false;
		}
	}

	async function loadTunnelOnly() {
		tunnelOnlyLoading = true;
		try {
			tunnelOnly = await zt.tunnelOnlyPreview();
			tunnelOnlyError = null;
		} catch (err) {
			tunnelOnlyError = errMsg(err, 'Could not check tunnel-only mode');
		} finally {
			tunnelOnlyLoading = false;
		}
	}

	let refreshing = $state(false);
	async function refresh() {
		refreshing = true;
		try {
			await loadAll();
		} finally {
			refreshing = false;
		}
	}

	function showNotes(title: string, notes: string[]) {
		if (notes.length) lastNotes = { title, notes };
	}

	// ---------------------------------------------------------------- create tunnel
	let createName = $state('amira-panel');
	let createAccountId = $state('');
	let useExisting = $state(false);
	let remoteTunnels = $state<{ id: string; name: string; status: string; created_at: string }[]>([]);
	let remoteLoading = $state(false);
	let remoteError = $state<string | null>(null);
	let existingTunnelId = $state('');
	let creating = $state(false);
	let createError = $state<string | null>(null);

	function prefillCreateForm() {
		const accounts = status?.accounts ?? [];
		if (!createAccountId && accounts.length === 1) createAccountId = accounts[0].id;
	}

	function accountLabel(id: string): string {
		return status?.accounts.find((a) => a.id === id)?.name ?? 'Choose a Cloudflare account';
	}

	async function loadRemoteTunnels() {
		if (!createAccountId) return;
		remoteLoading = true;
		remoteError = null;
		existingTunnelId = '';
		try {
			remoteTunnels = await zt.listRemoteTunnels(createAccountId);
		} catch (err) {
			remoteTunnels = [];
			remoteError = errMsg(err, 'Could not list the tunnels in this account');
			toast.error('Could not list the tunnels', { description: remoteError });
		} finally {
			remoteLoading = false;
		}
	}

	function onAccountChange(v: string) {
		createAccountId = v;
		if (useExisting) loadRemoteTunnels();
	}

	function onUseExistingChange(v: boolean) {
		useExisting = v;
		if (v && remoteTunnels.length === 0) loadRemoteTunnels();
	}

	function remoteLabel(id: string): string {
		const t = remoteTunnels.find((r) => r.id === id);
		return t ? `${t.name} (${t.status})` : 'Choose a tunnel';
	}

	let canCreate = $derived(
		!!createAccountId && (useExisting ? !!existingTunnelId : createName.trim().length > 0) && !creating
	);

	async function createTunnel() {
		creating = true;
		createError = null;
		try {
			status = await zt.createTunnel({
				name: createName.trim(),
				account_id: createAccountId,
				...(useExisting && existingTunnelId ? { existing_tunnel_id: existingTunnelId } : {})
			});
			toast.success(useExisting ? 'Tunnel connected' : 'Tunnel created', {
				description: 'cloudflared is installed and running as a system service.'
			});
			await Promise.all([loadRoutes(), loadTunnelOnly()]);
		} catch (err) {
			createError = errMsg(err, 'Could not set up the tunnel');
			toast.error('Could not set up the tunnel', { description: createError });
		} finally {
			creating = false;
		}
	}

	// ---------------------------------------------------------------- restart / remove
	let restarting = $state(false);
	async function restartTunnel() {
		restarting = true;
		try {
			status = await zt.restartTunnel();
			toast.success('cloudflared restarted');
			await loadTunnelOnly();
		} catch (err) {
			toast.error('Could not restart cloudflared', { description: errMsg(err, 'Unknown error') });
		} finally {
			restarting = false;
		}
	}

	let removeOpen = $state(false);
	let removeDeleteRemote = $state(false);
	let removing = $state(false);
	let removeError = $state<string | null>(null);

	function openRemove() {
		removeDeleteRemote = tunnel?.created_by_panel ?? false;
		removeError = null;
		removeOpen = true;
	}

	async function removeTunnel() {
		removing = true;
		removeError = null;
		try {
			const res = await zt.removeTunnel(removeDeleteRemote);
			toast.success('Tunnel removed from this server');
			showNotes('Tunnel removed', res.notes);
			removeOpen = false;
			routesData = null;
			tunnelOnly = null;
			await loadStatus();
		} catch (err) {
			removeError = errMsg(err, 'Could not remove the tunnel');
			toast.error('Could not remove the tunnel', { description: removeError });
		} finally {
			removing = false;
		}
	}

	// ---------------------------------------------------------------- health / labels
	const healthLabel: Record<TunnelHealth, string> = {
		healthy: 'Healthy',
		degraded: 'Degraded',
		down: 'Down',
		inactive: 'Inactive',
		unknown: 'Unknown'
	};
	const GREEN = 'border-transparent bg-emerald-500/15 text-emerald-700 dark:text-emerald-400';
	const AMBER = 'border-transparent bg-amber-500/15 text-amber-700 dark:text-amber-400';
	const RED = 'border-transparent bg-red-500/15 text-red-700 dark:text-red-400';
	const GREY = 'border-transparent bg-muted text-muted-foreground';
	const healthClass: Record<TunnelHealth, string> = {
		healthy: GREEN,
		degraded: AMBER,
		down: RED,
		inactive: RED,
		unknown: GREY
	};

	const dnsLabel: Record<DnsState, string> = {
		ok: 'Points at tunnel',
		missing: 'No record yet',
		points_here: 'Points at this server',
		other_tunnel: 'Another tunnel',
		conflict: 'Points elsewhere',
		no_zone: 'Zone not in Cloudflare account'
	};
	const dnsHelp: Record<DnsState, string> = {
		ok: 'The CNAME to this tunnel is already in place.',
		missing: 'Nothing exists at this name yet; the panel can create the CNAME.',
		points_here: 'An A/AAAA record points at this server. Routing it replaces that record (you will be asked).',
		other_tunnel: 'Served by another Cloudflare Tunnel (for example the old server). Routing it moves the name to this tunnel (you will be asked).',
		conflict: 'A record points somewhere else. The panel leaves it alone; change it in Cloudflare first.',
		no_zone: "This hostname's domain is not in the token's Cloudflare account."
	};
	const dnsClass: Record<DnsState, string> = {
		ok: GREEN,
		missing: GREY,
		points_here: AMBER,
		other_tunnel: AMBER,
		conflict: RED,
		no_zone: RED
	};

	const groupDefs: { kind: RouteKind; label: string }[] = [
		{ kind: 'panel', label: 'Panel' },
		{ kind: 'webmail', label: 'Webmail' },
		{ kind: 'code_editor', label: 'Code editor' },
		{ kind: 'site', label: 'Sites' },
		{ kind: 'custom', label: 'Custom hostnames' }
	];

	type Row = ZtRouteCandidate & { synthetic?: boolean };

	let groups = $derived.by(() => {
		const cands: Row[] = [...(routesData?.candidates ?? [])];
		// Custom routes that the candidate list does not mention: still show them so they can be turned off.
		for (const r of routesData?.routes ?? []) {
			if (cands.some((c) => c.hostname === r.hostname)) continue;
			cands.push({
				hostname: r.hostname,
				kind: r.kind,
				domain_id: r.domain_id,
				owner: null,
				ssl: false,
				zone: r.zone_id ? { id: r.zone_id, name: r.zone_name ?? '' } : null,
				dns: { state: 'ok', current: [] },
				route: r,
				supported: true,
				reason: null,
				synthetic: true
			});
		}
		return groupDefs
			.map((g) => {
				const rows = cands.filter((c) => c.kind === g.kind);
				// Solo is single-admin: the backend sends owner = null, so the column only shows if it ever carries one.
				return { ...g, rows, showOwner: rows.some((r) => r.owner) };
			})
			.filter((g) => g.rows.length > 0);
	});

	// ---------------------------------------------------------------- route preview / apply
	type PendingRoute = { hostname: string; kind: RouteKind; enabled: boolean; service?: string };
	let routeOpen = $state(false);
	let pending = $state<PendingRoute | null>(null);
	let routePreview = $state<RoutePreview | null>(null);
	let previewLoading = $state(false);
	let previewError = $state<string | null>(null);
	let replaceConfirm = $state(false);
	let origin = $state<RouteOrigin>('auto');
	let applying = $state(false);
	let applyError = $state<string | null>(null);

	const originLabel: Record<RouteOrigin, string> = {
		auto: 'Automatic (HTTPS when the site has a certificate)',
		http: 'HTTP (port 80)',
		https: 'HTTPS (port 443)'
	};

	function buildRequest(forApply: boolean): RouteRequest | null {
		const p = pending;
		if (!p) return null;
		const req: RouteRequest = { hostname: p.hostname, enabled: p.enabled };
		if (p.enabled && p.kind === 'site') req.origin = origin;
		if (p.enabled && p.service) req.service = p.service;
		if (forApply && p.enabled && routePreview?.needs_replace_confirmation && replaceConfirm) {
			req.replace_records = true;
		}
		return req;
	}

	async function runPreview() {
		const req = buildRequest(false);
		if (!req) return;
		previewLoading = true;
		previewError = null;
		routePreview = null;
		replaceConfirm = false;
		try {
			routePreview = await zt.previewRoute(req);
		} catch (err) {
			previewError = errMsg(err, 'Could not preview this change');
			toast.error('Could not preview this change', { description: previewError });
		} finally {
			previewLoading = false;
		}
	}

	function openRoutePreview(p: PendingRoute) {
		pending = p;
		origin = 'auto';
		applyError = null;
		routeOpen = true;
		runPreview();
	}

	function onToggle(row: Row, enabled: boolean) {
		openRoutePreview({
			hostname: row.hostname,
			kind: row.kind,
			enabled,
			service: row.kind === 'custom' ? row.route?.service : undefined
		});
	}

	function onOriginChange(v: string) {
		origin = v as RouteOrigin;
		runPreview();
	}

	let canApply = $derived(
		!!routePreview &&
			!routePreview.blocked &&
			!previewLoading &&
			!applying &&
			(!routePreview.needs_replace_confirmation || replaceConfirm)
	);

	async function applyRoute() {
		const req = buildRequest(true);
		if (!req) return;
		applying = true;
		applyError = null;
		try {
			const res = await zt.applyRoute(req);
			toast.success(req.enabled ? `${req.hostname} is now served through the tunnel` : `${req.hostname} no longer uses the tunnel`);
			showNotes(req.hostname, res.notes);
			routeOpen = false;
			customHostname = '';
			customService = '';
			await Promise.all([loadRoutes(), loadStatus(), loadTunnelOnly()]);
		} catch (err) {
			applyError = errMsg(err, 'Could not apply this change');
			toast.error('Could not apply this change', { description: applyError });
		} finally {
			applying = false;
		}
	}

	// ---------------------------------------------------------------- custom hostname
	let customHostname = $state('');
	let customService = $state('');
	let customValid = $derived(
		/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(customHostname.trim()) && /^(https?|tcp|ssh|unix):\/\/\S+$/i.test(customService.trim())
	);

	function previewCustom() {
		openRoutePreview({
			hostname: customHostname.trim().toLowerCase(),
			kind: 'custom',
			enabled: true,
			service: customService.trim()
		});
	}

	// ---------------------------------------------------------------- tunnel-only mode
	let enableTOOpen = $state(false);
	let includePanelPorts = $state(false);
	let understood = $state(false);
	let settingTO = $state(false);
	let toError = $state<string | null>(null);
	let disableTOOpen = $state(false);

	function openEnableTO() {
		includePanelPorts = false;
		understood = false;
		toError = null;
		enableTOOpen = true;
	}

	async function enableTunnelOnly() {
		settingTO = true;
		toError = null;
		try {
			tunnelOnly = await zt.setTunnelOnly({
				enabled: true,
				include_panel_ports: includePanelPorts && (tunnelOnly?.panel_routed ?? false),
				confirm: true
			});
			toast.success('Tunnel-only mode is on', {
				description: 'Ports 80 and 443 are closed; visitors reach your sites through Cloudflare.'
			});
			enableTOOpen = false;
			await loadStatus();
		} catch (err) {
			toError = errMsg(err, 'Could not turn on tunnel-only mode');
			toast.error('Could not turn on tunnel-only mode', { description: toError });
		} finally {
			settingTO = false;
		}
	}

	async function disableTunnelOnly() {
		try {
			tunnelOnly = await zt.setTunnelOnly({ enabled: false, include_panel_ports: false, confirm: true });
			toast.success('Tunnel-only mode is off', { description: 'Ports 80 and 443 are open again.' });
			await loadStatus();
		} catch (err) {
			toast.error('Could not turn off tunnel-only mode', { description: errMsg(err, 'Unknown error') });
			throw err; // keep the confirm dialog open
		}
	}
</script>

{#snippet permissionBox(label: string, perm: ZtPermission)}
	<Alert.Root class="border-amber-500/40 bg-amber-500/5" data-testid="zt-permission-warning">
		<KeyRound class="text-amber-600 dark:text-amber-400" />
		<Alert.Title>{perm.missing.length ? `The Cloudflare token cannot manage ${label} yet` : `Cloudflare refused the ${label} check`}</Alert.Title>
		<Alert.Description>
			{#if perm.missing.length}
				<p>
					This is expected with a token made for DNS only. Edit the token in the Cloudflare dashboard (My Profile →
					API Tokens), add the permissions below, then press Refresh here. Nothing has been changed on this server.
				</p>
			{:else}
				<p>
					Cloudflare refused the panel's checks — see its message below (an IP allowlist on the token, or too many
					failed calls for a while). Nothing has been changed on this server.
				</p>
			{/if}
			{#if perm.missing.length}
				<ul class="ml-4 list-disc">
					{#each perm.missing as m (m)}
						<li class="font-medium text-foreground">{m}</li>
					{/each}
				</ul>
			{/if}
			{#if perm.detail}
				<p class="text-xs">Cloudflare said: <span class="font-mono">{perm.detail}</span></p>
			{/if}
		</Alert.Description>
	</Alert.Root>
{/snippet}

{#snippet stringList(items: string[], cls: string)}
	<ul class="ml-4 list-disc space-y-0.5 text-sm {cls}">
		{#each items as item (item)}
			<li>{item}</li>
		{/each}
	</ul>
{/snippet}

<div class="space-y-6">
	<div class="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
		<p class="max-w-3xl text-sm text-muted-foreground">
			A Cloudflare Tunnel lets visitors reach this server through Cloudflare without opening ports to the internet.
			A small program (cloudflared) keeps an outgoing connection to Cloudflare, and Cloudflare sends your hostnames'
			traffic down that connection.
		</p>
		<Button variant="outline" size="sm" onclick={refresh} disabled={refreshing || statusLoading}>
			<RefreshCw class="mr-2 h-4 w-4 {refreshing ? 'animate-spin' : ''}" />
			Refresh
		</Button>
	</div>

	{#if lastNotes}
		<Alert.Root data-testid="zt-notes">
			<CheckCircle2 class="text-emerald-600 dark:text-emerald-400" />
			<Alert.Title class="flex items-center justify-between gap-2">
				<span>{lastNotes.title}: what the panel did</span>
				<button
					type="button"
					class="rounded p-0.5 text-muted-foreground hover:text-foreground"
					aria-label="Dismiss"
					onclick={() => (lastNotes = null)}
				>
					<X class="h-4 w-4" />
				</button>
			</Alert.Title>
			<Alert.Description>
				{@render stringList(lastNotes.notes, '')}
			</Alert.Description>
		</Alert.Root>
	{/if}

	{#if statusLoading}
		<div class="space-y-4">
			<Skeleton class="h-40" />
			<Skeleton class="h-64" />
		</div>
	{:else if statusError && !status}
		<Alert.Root variant="destructive">
			<AlertTriangle />
			<Alert.Title>Could not load the Cloudflare status</Alert.Title>
			<Alert.Description>
				<p>{statusError}</p>
				<Button variant="outline" size="sm" class="mt-2" onclick={refresh}>Try again</Button>
			</Alert.Description>
		</Alert.Root>
	{:else if status}
		{#if !tokenConfigured}
			<!-- No token -->
			<Card.Root data-testid="zt-no-token">
				<Card.Header>
					<Card.Title class="flex items-center gap-2"><KeyRound class="h-4 w-4" />Connect a Cloudflare API token first</Card.Title>
					<Card.Description>
						The panel talks to Cloudflare with its global Cloudflare API token. Add it under
						<a href={SETTINGS_HREF} class="font-medium text-primary underline-offset-4 hover:underline">Settings</a> → DNS tab →
						Global Cloudflare Token.
					</Card.Description>
				</Card.Header>
				<Card.Content class="space-y-2 text-sm">
					<p>Create the token in the Cloudflare dashboard (My Profile → API Tokens → Create Token) with these permissions:</p>
					<ul class="ml-4 list-disc space-y-0.5">
						<li><span class="font-medium">Account → Cloudflare Tunnel: Edit</span> (create and run the tunnel)</li>
						<li><span class="font-medium">Account → Account Settings: Read</span> (find your Cloudflare account)</li>
						<li><span class="font-medium">Zone → DNS: Edit</span> and <span class="font-medium">Zone → Zone: Read</span> (point hostnames at the tunnel)</li>
					</ul>
					<p class="text-muted-foreground">
						For the Access tab, also add Account → Access: Apps and Policies: Edit and Account → Access: Organizations,
						Identity Providers, and Groups: Read.
					</p>
				</Card.Content>
				<Card.Footer>
					<Button href={SETTINGS_HREF} variant="outline" size="sm">
						<ExternalLink class="mr-2 h-4 w-4" />Open Settings
					</Button>
				</Card.Footer>
			</Card.Root>
		{:else}
			{#each permWarnings as w (w.label)}
				{@render permissionBox(w.label, w.perm)}
			{/each}

			{#if !tunnel}
				<!-- Create tunnel -->
				<Card.Root data-testid="zt-create-tunnel">
					<Card.Header>
						<Card.Title class="flex items-center gap-2"><Cloud class="h-4 w-4" />Create a tunnel</Card.Title>
						<Card.Description>
							The panel installs cloudflared {status.cloudflared.pinned_version} (a checked, fixed version) and starts it
							as a system service; the tunnel's secret token is stored on this server, readable by root only.
						</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-4">
						<div class="grid gap-4 md:grid-cols-2">
							<div class="grid gap-2">
								<Label for="zt-account">Cloudflare account</Label>
								{#if status.accounts.length === 0}
									<p class="text-sm text-muted-foreground">
										The token cannot see any Cloudflare account. Add the permission Account → Account Settings: Read.
									</p>
								{:else}
									<Select.Root type="single" value={createAccountId} onValueChange={(v) => v && onAccountChange(v)}>
										<Select.Trigger id="zt-account" class="w-full" disabled={creating}>
											<span>{accountLabel(createAccountId)}</span>
										</Select.Trigger>
										<Select.Content>
											{#each status.accounts as a (a.id)}
												<Select.Item value={a.id}>{a.name}</Select.Item>
											{/each}
										</Select.Content>
									</Select.Root>
								{/if}
							</div>
							<div class="grid gap-2">
								<Label for="zt-name">Tunnel name</Label>
								<Input id="zt-name" bind:value={createName} disabled={creating || useExisting} placeholder="amira-panel" />
								<p class="text-xs text-muted-foreground">Only a label in the Cloudflare dashboard.</p>
							</div>
						</div>

						<div class="flex items-start gap-2">
							<Checkbox
								id="zt-existing"
								checked={useExisting}
								onCheckedChange={(v) => onUseExistingChange(v === true)}
								disabled={creating || !createAccountId}
							/>
							<div class="grid gap-1">
								<Label for="zt-existing" class="font-normal">Connect a tunnel that already exists in this account instead</Label>
								<p class="text-xs text-muted-foreground">For example after reinstalling this server.</p>
							</div>
						</div>

						{#if useExisting}
							<div class="grid gap-2 md:max-w-md">
								<Label for="zt-existing-id">Existing tunnel</Label>
								{#if remoteLoading}
									<p class="flex items-center gap-2 text-sm text-muted-foreground">
										<Loader2 class="h-4 w-4 animate-spin" />Loading tunnels…
									</p>
								{:else if remoteError}
									<p class="text-sm text-destructive">{remoteError}</p>
									<Button variant="outline" size="sm" class="w-fit" onclick={loadRemoteTunnels}>Try again</Button>
								{:else if remoteTunnels.length === 0}
									<p class="text-sm text-muted-foreground">There are no tunnels in this account yet.</p>
								{:else}
									<Select.Root type="single" value={existingTunnelId} onValueChange={(v) => v && (existingTunnelId = v)}>
										<Select.Trigger id="zt-existing-id" class="w-full" disabled={creating}>
											<span>{remoteLabel(existingTunnelId)}</span>
										</Select.Trigger>
										<Select.Content>
											{#each remoteTunnels as t (t.id)}
												<Select.Item value={t.id}>{t.name} ({t.status})</Select.Item>
											{/each}
										</Select.Content>
									</Select.Root>
								{/if}
							</div>
						{/if}

						{#if createError}
							<p class="text-sm text-destructive">{createError}</p>
						{/if}
					</Card.Content>
					<Card.Footer>
						<Button onclick={createTunnel} disabled={!canCreate || !tunnelPermOk} data-testid="zt-create-button">
							{#if creating}
								<Loader2 class="mr-2 h-4 w-4 animate-spin" />Setting up… (this can take a minute)
							{:else}
								<Plus class="mr-2 h-4 w-4" />{useExisting ? 'Connect tunnel' : 'Create tunnel'}
							{/if}
						</Button>
						{#if !tunnelPermOk}
							<span class="ml-3 text-xs text-muted-foreground">Needs the Cloudflare Tunnel permission above.</span>
						{/if}
					</Card.Footer>
				</Card.Root>
			{:else}
				<!-- Tunnel status -->
				<Card.Root data-testid="zt-tunnel-status" data-tunnel-status={tunnel.status}>
					<Card.Header>
						<div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
							<div class="min-w-0">
								<Card.Title class="flex flex-wrap items-center gap-2">
									<Cloud class="h-4 w-4 text-muted-foreground" />
									{tunnel.name}
									<Badge variant="outline" class={healthClass[tunnel.status]}>{healthLabel[tunnel.status]}</Badge>
									{#if tunnel.tunnel_only}
										<Badge variant="outline" class={AMBER}><Lock />Tunnel only</Badge>
									{/if}
								</Card.Title>
								<Card.Description class="mt-1 break-all font-mono text-xs">{tunnel.id}</Card.Description>
							</div>
							<div class="flex shrink-0 gap-2">
								<Button variant="outline" size="sm" onclick={restartTunnel} disabled={restarting}>
									<RotateCw class="mr-2 h-4 w-4 {restarting ? 'animate-spin' : ''}" />Restart
								</Button>
								<Button variant="outline" size="sm" class="text-destructive hover:text-destructive" onclick={openRemove}>
									<Trash2 class="mr-2 h-4 w-4" />Remove
								</Button>
							</div>
						</div>
					</Card.Header>
					<Card.Content class="space-y-4">
						<dl class="grid gap-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
							<div>
								<dt class="text-muted-foreground">On this server</dt>
								<dd class="font-medium">
									{#if tunnel.local_ready === null}
										<span class="text-muted-foreground">cloudflared not answering</span>
									{:else if tunnel.local_ready}
										<span class="text-emerald-700 dark:text-emerald-400">Ready</span>
										· {tunnel.local_connections ?? 0} connection{tunnel.local_connections === 1 ? '' : 's'}
									{:else}
										<span class="text-red-700 dark:text-red-400">Not ready</span>
									{/if}
								</dd>
							</div>
							<div>
								<dt class="text-muted-foreground">cloudflared</dt>
								<dd class="font-medium">
									{#if status.cloudflared.installed}
										{status.cloudflared.version ?? 'installed'}
										{#if status.cloudflared.version && status.cloudflared.version !== status.cloudflared.pinned_version}
											<span class="text-xs font-normal text-muted-foreground">(panel ships {status.cloudflared.pinned_version})</span>
										{/if}
									{:else}
										<span class="text-red-700 dark:text-red-400">Not installed</span>
									{/if}
								</dd>
							</div>
							<div>
								<dt class="text-muted-foreground">System service</dt>
								<dd class="font-medium">
									{#if status.cloudflared.service_active}
										<span class="text-emerald-700 dark:text-emerald-400">Running</span>
									{:else}
										<span class="text-red-700 dark:text-red-400">Stopped</span>
									{/if}
								</dd>
							</div>
							<div>
								<dt class="text-muted-foreground">DNS target</dt>
								<dd class="break-all font-mono text-xs">{tunnel.cname_target}</dd>
							</div>
						</dl>

						<div>
							<h4 class="mb-2 text-sm font-medium">Connectors <span class="font-normal text-muted-foreground">(running cloudflared instances Cloudflare sees)</span></h4>
							{#if tunnel.connectors.length === 0}
								<p class="text-sm text-muted-foreground">
									Cloudflare sees no connected cloudflared. If the service is running, give it a few seconds and press Refresh.
								</p>
							{:else}
								<div class="overflow-x-auto rounded-md border">
									<Table.Root>
										<Table.Header>
											<Table.Row>
												<Table.Head>ID</Table.Head>
												<Table.Head>Version</Table.Head>
												<Table.Head>Origin IP</Table.Head>
												<Table.Head>Data centres</Table.Head>
												<Table.Head>Connected</Table.Head>
											</Table.Row>
										</Table.Header>
										<Table.Body>
											{#each tunnel.connectors as c (c.id)}
												<Table.Row>
													<Table.Cell class="font-mono text-xs" title={c.id}>{c.id.slice(0, 8)}</Table.Cell>
													<Table.Cell>{c.version ?? '—'}</Table.Cell>
													<Table.Cell class="font-mono text-xs">{c.origin_ip ?? '—'}</Table.Cell>
													<Table.Cell>{c.colos.length ? c.colos.join(', ') : '—'}</Table.Cell>
													<Table.Cell>{c.opened_at ? relativeTime(c.opened_at) : '—'}</Table.Cell>
												</Table.Row>
											{/each}
										</Table.Body>
									</Table.Root>
								</div>
							{/if}
						</div>
					</Card.Content>
				</Card.Root>

				<!-- Hostname routes -->
				<Card.Root data-testid="zt-routes">
					<Card.Header>
						<Card.Title class="flex items-center gap-2"><Globe class="h-4 w-4" />Hostnames</Card.Title>
						<Card.Description>
							Turn a hostname on to serve it through the tunnel. The panel adds the tunnel rule and points the hostname's
							DNS at the tunnel. You see exactly what will change before anything happens.
						</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-6">
						{#if routesLoading && !routesData}
							<Skeleton class="h-40" />
						{:else if routesError && !routesData}
							<div class="space-y-2">
								<p class="text-sm text-destructive">{routesError}</p>
								<Button variant="outline" size="sm" onclick={loadRoutes}>Try again</Button>
							</div>
						{:else if routesData}
							{#if groups.length === 0}
								<p class="text-sm text-muted-foreground">This server has no hostnames to route yet.</p>
							{/if}
							{#each groups as g (g.kind)}
								<div>
									<h4 class="mb-2 text-sm font-semibold">{g.label}</h4>
									<div class="overflow-x-auto rounded-md border">
										<Table.Root>
											<Table.Header>
												<Table.Row>
													<Table.Head>Hostname</Table.Head>
													{#if g.showOwner}<Table.Head>Owner</Table.Head>{/if}
													<Table.Head>DNS</Table.Head>
													<Table.Head class="text-right">Serve through Cloudflare Tunnel</Table.Head>
												</Table.Row>
											</Table.Header>
											<Table.Body>
												{#each g.rows as row (row.hostname)}
													<Table.Row data-testid="zt-route-row" data-hostname={row.hostname}>
														<Table.Cell class="align-top">
															<div class="font-medium break-all">{row.hostname}</div>
															{#if row.route}
																<div class="mt-0.5 text-xs text-muted-foreground">
																	→ <span class="font-mono">{row.route.service}</span>
																	{#if row.route.status === 'pending'}
																		<Badge variant="outline" class="ml-1 {AMBER}">Pending</Badge>
																	{:else if row.route.status === 'error'}
																		<Badge variant="outline" class="ml-1 {RED}">Error</Badge>
																	{/if}
																</div>
																{#if row.route.last_error}
																	<p class="mt-0.5 text-xs text-destructive">{row.route.last_error}</p>
																{/if}
															{/if}
															{#if !row.supported && row.reason}
																<p class="mt-0.5 text-xs text-muted-foreground">{row.reason}</p>
															{/if}
														</Table.Cell>
														{#if g.showOwner}
															<Table.Cell class="align-top text-sm">{row.owner ?? '—'}</Table.Cell>
														{/if}
														<Table.Cell class="align-top">
															{#if row.synthetic}
																<span class="text-xs text-muted-foreground">—</span>
															{:else}
																<Tooltip.Root>
																	<Tooltip.Trigger>
																		<Badge variant="outline" class="cursor-help {dnsClass[row.dns.state]}">{dnsLabel[row.dns.state]}</Badge>
																	</Tooltip.Trigger>
																	<Tooltip.Content>
																		<div class="max-w-xs space-y-1 text-xs">
																			<p>{dnsHelp[row.dns.state]}</p>
																			{#if row.dns.current.length}
																				<p class="font-medium">Current records:</p>
																				{#each row.dns.current as rec, i (i)}
																					<p class="font-mono">
																						{rec.type} {rec.content}{rec.proxied ? ' (proxied)' : ''}
																					</p>
																				{/each}
																			{:else}
																				<p>No records at this name.</p>
																			{/if}
																		</div>
																	</Tooltip.Content>
																</Tooltip.Root>
															{/if}
														</Table.Cell>
														<Table.Cell class="text-right align-top">
															<Switch
																aria-label="Serve {row.hostname} through Cloudflare Tunnel"
																bind:checked={() => row.route != null, (v) => onToggle(row, v)}
																disabled={!row.supported || routeOpen}
															/>
														</Table.Cell>
													</Table.Row>
												{/each}
											</Table.Body>
										</Table.Root>
									</div>
								</div>
							{/each}

							{#if routesData.unmanaged_rules.length}
								<div>
									<h4 class="mb-1 text-sm font-semibold">Other rules in this tunnel</h4>
									<p class="mb-2 text-xs text-muted-foreground">
										Rules in this tunnel not managed by the panel are kept as they are.
									</p>
									<ul class="space-y-1 text-sm">
										{#each routesData.unmanaged_rules as r, i (i)}
											<li class="font-mono text-xs">
												{r.hostname ?? '(any hostname)'}{r.path ? r.path : ''} → {r.service}
											</li>
										{/each}
									</ul>
								</div>
							{/if}
						{/if}

						<!-- Custom hostname -->
						<div class="rounded-md border border-dashed p-4">
							<h4 class="mb-1 text-sm font-semibold">Add a custom hostname</h4>
							<p class="mb-3 text-xs text-muted-foreground">
								Send a hostname to any service listening on this server, e.g. an app on port 8080.
							</p>
							<div class="grid gap-3 md:grid-cols-[1fr_1fr_auto] md:items-end">
								<div class="grid gap-1.5">
									<Label for="zt-custom-host">Hostname</Label>
									<Input id="zt-custom-host" bind:value={customHostname} placeholder="app.example.com" />
								</div>
								<div class="grid gap-1.5">
									<Label for="zt-custom-service">Local service</Label>
									<Input id="zt-custom-service" bind:value={customService} placeholder="http://127.0.0.1:8080" class="font-mono" />
								</div>
								<Button onclick={previewCustom} disabled={!customValid || routeOpen}>
									<Plus class="mr-2 h-4 w-4" />Preview
								</Button>
							</div>
						</div>
					</Card.Content>
				</Card.Root>

				<!-- Tunnel-only mode -->
				<Card.Root data-testid="zt-tunnel-only">
					<Card.Header>
						<div class="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
							<div>
								<Card.Title class="flex items-center gap-2">
									<ShieldAlert class="h-4 w-4" />Tunnel-only mode
									{#if tunnelOnly?.enabled}
										<Badge variant="outline" class={AMBER}><Lock />On</Badge>
									{:else if tunnelOnly}
										<Badge variant="outline" class={GREY}><LockOpen />Off</Badge>
									{/if}
								</Card.Title>
								<Card.Description>
									Close the public web ports in the firewall so your sites can only be reached through Cloudflare. This hides
									the server's address from attackers who scan the internet.
								</Card.Description>
							</div>
							{#if tunnelOnly}
								{#if tunnelOnly.enabled}
									<Button variant="outline" onclick={() => (disableTOOpen = true)}>
										<LockOpen class="mr-2 h-4 w-4" />Turn off
									</Button>
								{:else}
									<Button onclick={openEnableTO} disabled={!tunnelOnly.can_enable}>
										<Lock class="mr-2 h-4 w-4" />Turn on…
									</Button>
								{/if}
							{/if}
						</div>
					</Card.Header>
					<Card.Content class="space-y-4">
						{#if tunnelOnlyLoading && !tunnelOnly}
							<Skeleton class="h-24" />
						{:else if tunnelOnlyError && !tunnelOnly}
							<div class="space-y-2">
								<p class="text-sm text-destructive">{tunnelOnlyError}</p>
								<Button variant="outline" size="sm" onclick={loadTunnelOnly}>Try again</Button>
							</div>
						{:else if tunnelOnly}
							{#if tunnelOnly.blockers.length}
								<div>
									<p class="text-sm font-medium">Not possible yet:</p>
									{@render stringList(tunnelOnly.blockers, 'text-muted-foreground')}
								</div>
							{/if}
							<div class="grid gap-4 md:grid-cols-2">
								{#if tunnelOnly.will_close.length}
									<div>
										<p class="text-sm font-medium">{tunnelOnly.enabled ? 'Closed' : 'Will close'}</p>
										{@render stringList(tunnelOnly.will_close, '')}
									</div>
								{/if}
								{#if tunnelOnly.will_keep.length}
									<div>
										<p class="text-sm font-medium">Stays open</p>
										{@render stringList(tunnelOnly.will_keep, 'text-muted-foreground')}
									</div>
								{/if}
							</div>
							{#if tunnelOnly.unrouted.length}
								<div class="rounded-md border border-red-500/40 bg-red-500/5 p-3">
									<p class="text-sm font-medium text-red-700 dark:text-red-400">
										{tunnelOnly.enabled ? 'Offline for visitors (not served through the tunnel):' : 'These sites go offline (not served through the tunnel):'}
									</p>
									{@render stringList(tunnelOnly.unrouted, 'text-red-700 dark:text-red-400')}
								</div>
							{/if}
							{#if tunnelOnly.warnings.length}
								<div class="text-amber-700 dark:text-amber-400">
									{@render stringList(tunnelOnly.warnings, '')}
								</div>
							{/if}
						{/if}
					</Card.Content>
				</Card.Root>
			{/if}
		{/if}
	{/if}
</div>

<!-- Route preview dialog -->
<Dialog.Root bind:open={routeOpen}>
	<Dialog.Content class="sm:max-w-xl">
		<Dialog.Header>
			<Dialog.Title>
				{#if pending?.enabled}
					Serve {pending.hostname} through the tunnel?
				{:else if pending}
					Stop serving {pending.hostname} through the tunnel?
				{/if}
			</Dialog.Title>
			<Dialog.Description>Nothing changes until you confirm.</Dialog.Description>
		</Dialog.Header>

		<div class="space-y-4">
			{#if pending?.enabled && pending.kind === 'site'}
				<div class="grid gap-1.5">
					<Label for="zt-origin">How cloudflared talks to the site</Label>
					<Select.Root type="single" value={origin} onValueChange={(v) => v && onOriginChange(v)}>
						<Select.Trigger id="zt-origin" class="w-full" disabled={previewLoading || applying}>
							<span>{originLabel[origin]}</span>
						</Select.Trigger>
						<Select.Content>
							<Select.Item value="auto">{originLabel.auto}</Select.Item>
							<Select.Item value="https">{originLabel.https}</Select.Item>
							<Select.Item value="http">{originLabel.http}</Select.Item>
						</Select.Content>
					</Select.Root>
				</div>
			{/if}

			{#if previewLoading}
				<p class="flex items-center gap-2 text-sm text-muted-foreground">
					<Loader2 class="h-4 w-4 animate-spin" />Checking Cloudflare…
				</p>
			{:else if previewError}
				<p class="text-sm text-destructive">{previewError}</p>
				<Button variant="outline" size="sm" onclick={runPreview}>Try again</Button>
			{:else if routePreview}
				<div>
					<p class="mb-1 text-sm font-medium">{routePreview.blocked ? 'This cannot be done right now:' : 'What will happen:'}</p>
					{@render stringList(routePreview.actions, routePreview.blocked ? 'text-destructive' : '')}
				</div>
				{#if routePreview.warnings.length}
					<div class="rounded-md border border-amber-500/40 bg-amber-500/5 p-3 text-amber-800 dark:text-amber-300">
						<p class="mb-1 flex items-center gap-1.5 text-sm font-medium"><AlertTriangle class="h-4 w-4" />Please note</p>
						{@render stringList(routePreview.warnings, '')}
					</div>
				{/if}
				{#if routePreview.ingress_rule}
					<p class="text-xs text-muted-foreground">
						Tunnel rule: <span class="font-mono">{routePreview.ingress_rule.hostname} → {routePreview.ingress_rule.service}</span>
					</p>
				{/if}
				{#if routePreview.needs_replace_confirmation && !routePreview.blocked}
					<div class="flex items-start gap-2 rounded-md border p-3">
						<Checkbox id="zt-replace" bind:checked={replaceConfirm} disabled={applying} />
						<div class="grid gap-1">
							<Label for="zt-replace">Replace the current DNS record(s) with this tunnel's CNAME</Label>
							<p class="text-xs text-muted-foreground">
								They are put back if you turn this hostname off again.
							</p>
						</div>
					</div>
				{/if}
			{/if}

			{#if applyError}
				<p class="text-sm text-destructive">{applyError}</p>
			{/if}
		</div>

		<Dialog.Footer>
			<Button variant="outline" onclick={() => (routeOpen = false)} disabled={applying}>Cancel</Button>
			<Button
				onclick={applyRoute}
				disabled={!canApply}
				variant={pending?.enabled ? 'default' : 'destructive'}
				data-testid="zt-route-confirm"
			>
				{#if applying}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{/if}
				{pending?.enabled ? 'Serve through tunnel' : 'Stop using tunnel'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Remove tunnel -->
<AlertDialog.Root bind:open={removeOpen}>
	<AlertDialog.Content>
		<AlertDialog.Header>
			<AlertDialog.Title>Remove the tunnel from this server?</AlertDialog.Title>
			<AlertDialog.Description>
				cloudflared is stopped and its configuration removed. Hostnames served through the tunnel stop working until
				their DNS points at this server again; the panel restores the records it replaced.
			</AlertDialog.Description>
		</AlertDialog.Header>
		<div class="space-y-3">
			{#if tunnel?.tunnel_only}
				<p class="rounded-md border border-amber-500/40 bg-amber-500/5 p-2 text-sm text-amber-800 dark:text-amber-300">
					Tunnel-only mode is on: the panel reopens ports 80 and 443 first.
				</p>
			{/if}
			<div class="flex items-start gap-2">
				<Checkbox id="zt-delete-remote" bind:checked={removeDeleteRemote} disabled={removing} />
				<div class="grid gap-1">
					<Label for="zt-delete-remote">Also delete the tunnel in Cloudflare</Label>
					<p class="text-xs text-muted-foreground">
						{tunnel?.created_by_panel
							? 'The panel created this tunnel.'
							: 'This tunnel was created outside the panel; leave this off if anything else uses it.'}
					</p>
				</div>
			</div>
			{#if removeError}
				<p class="text-sm text-destructive">{removeError}</p>
			{/if}
		</div>
		<AlertDialog.Footer>
			<AlertDialog.Cancel disabled={removing}>Cancel</AlertDialog.Cancel>
			<Button variant="destructive" onclick={removeTunnel} disabled={removing}>
				{#if removing}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{/if}
				Remove tunnel
			</Button>
		</AlertDialog.Footer>
	</AlertDialog.Content>
</AlertDialog.Root>

<!-- Enable tunnel-only -->
<AlertDialog.Root bind:open={enableTOOpen}>
	<AlertDialog.Content class="sm:max-w-xl">
		<AlertDialog.Header>
			<AlertDialog.Title class="flex items-center gap-2">
				<AlertTriangle class="h-5 w-5 text-amber-600 dark:text-amber-400" />Turn on tunnel-only mode?
			</AlertDialog.Title>
			<AlertDialog.Description>
				The public web ports 80 and 443 close in the firewall. Visitors then reach your sites only through Cloudflare.
			</AlertDialog.Description>
		</AlertDialog.Header>
		<div class="space-y-3 text-sm">
			<ul class="ml-4 list-disc space-y-1">
				<li>SSH (port 22) and the mail ports are never closed by this.</li>
				<li>Let's Encrypt certificates keep renewing through the tunnel.</li>
				<li>You can turn it off again here at any time; the ports reopen immediately.</li>
			</ul>
			{#if tunnelOnly && !tunnelOnly.panel_routed}
				<p class="rounded-md border border-amber-500/40 bg-amber-500/5 p-2 text-amber-800 dark:text-amber-300">
					This panel is itself served by nginx on port 443. Serve the panel hostname through the tunnel first, or the
					panel is only reachable over SSH until tunnel-only mode is turned off again.
				</p>
			{/if}
			{#if tunnelOnly?.will_close.length}
				<div>
					<p class="font-medium">Will close</p>
					{@render stringList(tunnelOnly.will_close, '')}
				</div>
			{/if}
			{#if tunnelOnly?.unrouted.length}
				<div class="rounded-md border border-red-500/40 bg-red-500/5 p-3">
					<p class="font-medium text-red-700 dark:text-red-400">These sites go offline:</p>
					{@render stringList(tunnelOnly.unrouted, 'text-red-700 dark:text-red-400')}
				</div>
			{/if}
			{#if tunnelOnly?.warnings.length}
				<div class="text-amber-700 dark:text-amber-400">{@render stringList(tunnelOnly.warnings, '')}</div>
			{/if}
			<div class="flex items-start gap-2">
				<Checkbox
					id="zt-panel-ports"
					bind:checked={includePanelPorts}
					disabled={settingTO || !tunnelOnly?.panel_routed}
				/>
				<div class="grid gap-1">
					<Label for="zt-panel-ports">Also close the panel's direct ports (panel and code editor)</Label>
					<p class="text-xs text-muted-foreground">
						{tunnelOnly?.panel_routed
							? 'The panel stays reachable through its tunnel hostname.'
							: 'Only possible after the panel hostname is served through the tunnel.'}
					</p>
				</div>
			</div>
			<div class="flex items-start gap-2 rounded-md border p-3">
				<Checkbox id="zt-understood" bind:checked={understood} disabled={settingTO} />
				<Label for="zt-understood" class="leading-snug">
					I understand that anything not served through the tunnel is no longer reachable on ports 80 and 443.
				</Label>
			</div>
			{#if toError}
				<p class="text-destructive">{toError}</p>
			{/if}
		</div>
		<AlertDialog.Footer>
			<AlertDialog.Cancel disabled={settingTO}>Cancel</AlertDialog.Cancel>
			<Button
				variant="destructive"
				onclick={enableTunnelOnly}
				disabled={settingTO || !understood || !tunnelOnly?.can_enable}
				data-testid="zt-tunnel-only-confirm"
			>
				{#if settingTO}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{/if}
				Close ports 80 and 443
			</Button>
		</AlertDialog.Footer>
	</AlertDialog.Content>
</AlertDialog.Root>

<ConfirmDialog
	bind:open={disableTOOpen}
	title="Turn off tunnel-only mode?"
	description="Ports 80 and 443 open again, so sites are reachable directly as well as through the tunnel."
	confirmLabel="Reopen ports"
	onConfirm={disableTunnelOnly}
/>

