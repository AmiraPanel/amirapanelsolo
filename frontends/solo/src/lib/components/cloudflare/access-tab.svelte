<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		AlertTriangle,
		CheckCircle2,
		ExternalLink,
		Info,
		KeyRound,
		Loader2,
		RefreshCw,
		ShieldCheck,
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
	import { Textarea } from '$lib/components/ui/textarea';
	import {
		cloudflareZeroTrustApi as zt,
		type AccessPreview,
		type AccessRequest,
		type RouteKind,
		type ZtAccess,
		type ZtAccessApp,
		type ZtRouteCandidate,
		type ZtStatus
	} from '$lib/api/cloudflare-zero-trust';

	/** Where Solo configures its global Cloudflare API token (Settings → DNS tab). */
	const SETTINGS_HREF = '/admin/settings';

	function errMsg(err: unknown, fallback: string): string {
		return err instanceof Error && err.message ? err.message : fallback;
	}

	const GREEN = 'border-transparent bg-emerald-500/15 text-emerald-700 dark:text-emerald-400';
	const BLUE = 'border-transparent bg-sky-500/15 text-sky-700 dark:text-sky-400';
	const GREY = 'border-transparent bg-muted text-muted-foreground';

	const kindLabel: Record<RouteKind, string> = {
		panel: 'Panel',
		webmail: 'Webmail',
		code_editor: 'Code editor',
		site: 'Site',
		custom: 'Custom'
	};

	// ---------------------------------------------------------------- state
	let status = $state<ZtStatus | null>(null);
	let access = $state<ZtAccess | null>(null);
	let candidates = $state<ZtRouteCandidate[]>([]);
	let candidatesNote = $state<string | null>(null);
	let loading = $state(true);
	let statusError = $state<string | null>(null);
	let accessError = $state<string | null>(null);
	let refreshing = $state(false);
	let lastNotes = $state<{ title: string; notes: string[] } | null>(null);

	let tokenConfigured = $derived(status?.token.configured ?? false);
	let accessPerm = $derived(status?.permissions?.access ?? null);

	onMount(() => {
		loadAll();
	});

	async function loadAll() {
		await loadStatus();
		if (status?.token.configured) await Promise.all([loadAccess(), loadCandidates()]);
		loading = false;
	}

	async function loadStatus() {
		try {
			status = await zt.status();
			statusError = null;
		} catch (err) {
			statusError = errMsg(err, 'Could not load the Cloudflare status');
			toast.error('Could not load the Cloudflare status', { description: statusError });
		}
	}

	async function loadAccess() {
		try {
			access = await zt.access();
			accessError = null;
		} catch (err) {
			accessError = errMsg(err, 'Could not load Cloudflare Access');
			toast.error('Could not load Cloudflare Access', { description: accessError });
		}
	}

	async function loadCandidates() {
		try {
			const r = await zt.routes();
			candidates = r.candidates.filter((c) => c.kind !== 'custom' || c.route);
			candidatesNote = null;
		} catch (err) {
			candidates = [];
			candidatesNote = `This server's hostnames could not be listed (${errMsg(err, 'unknown error')}). Type the hostname instead.`;
		}
	}

	async function refresh() {
		refreshing = true;
		try {
			await loadAll();
		} finally {
			refreshing = false;
		}
	}

	// ---------------------------------------------------------------- remove app
	let removeTarget = $state<ZtAccessApp | null>(null);
	let removeOpen = $state(false);

	function askRemove(app: ZtAccessApp) {
		removeTarget = app;
		removeOpen = true;
	}

	async function removeApp() {
		const app = removeTarget;
		if (!app) return;
		try {
			const res = await zt.unprotect(app.id);
			toast.success(`${app.domain} is no longer protected by Cloudflare Access`);
			if (res.notes.length) lastNotes = { title: app.domain, notes: res.notes };
			await loadAccess();
		} catch (err) {
			toast.error('Could not remove the Access application', { description: errMsg(err, 'Unknown error') });
			throw err; // keep the dialog open
		}
	}

	// ---------------------------------------------------------------- protect form
	const CUSTOM = '__custom__';
	const durations: { value: string; label: string }[] = [
		{ value: '30m', label: '30 minutes' },
		{ value: '6h', label: '6 hours' },
		{ value: '24h', label: '24 hours' },
		{ value: '168h', label: '7 days' },
		{ value: '720h', label: '30 days' }
	];

	let hostChoice = $state('');
	let hostCustom = $state('');
	let path = $state('');
	let emailsText = $state('');
	let domainsText = $state('');
	let oneTimePin = $state(true);
	let idpIds = $state<string[]>([]);
	let sessionDuration = $state('24h');
	let bypassMachine = $state(true);

	let hostname = $derived((hostChoice === CUSTOM ? hostCustom : hostChoice).trim().toLowerCase());
	let chosenCandidate = $derived(candidates.find((c) => c.hostname === hostname) ?? null);
	let isPanelHost = $derived(chosenCandidate?.kind === 'panel');

	function splitList(text: string): string[] {
		return text
			.split(/[\s,;]+/)
			.map((s) => s.trim())
			.filter(Boolean);
	}
	let emails = $derived(splitList(emailsText));
	let emailDomains = $derived(splitList(domainsText).map((d) => d.replace(/^@/, '')));
	let badEmails = $derived(emails.filter((e) => !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e)));

	let formProblem = $derived.by(() => {
		if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(hostname)) return 'Choose or type a hostname.';
		if (path && !path.startsWith('/')) return 'The path must start with "/".';
		if (emails.length === 0 && emailDomains.length === 0) return 'Add at least one allowed email address or email domain.';
		if (badEmails.length) return `Not an email address: ${badEmails.join(', ')}`;
		if (!oneTimePin && idpIds.length === 0) return 'Choose at least one way to sign in (One-time PIN or an identity provider).';
		return null;
	});

	function hostLabel(v: string): string {
		if (!v) return 'Choose a hostname';
		if (v === CUSTOM) return 'Another hostname…';
		const c = candidates.find((x) => x.hostname === v);
		return c ? `${v} (${kindLabel[c.kind]})` : v;
	}

	function durationLabel(v: string): string {
		return durations.find((d) => d.value === v)?.label ?? v;
	}

	function toggleIdp(id: string, on: boolean) {
		idpIds = on ? [...new Set([...idpIds, id])] : idpIds.filter((x) => x !== id);
	}

	function buildRequest(): AccessRequest {
		const req: AccessRequest = {
			hostname,
			emails,
			email_domains: emailDomains,
			one_time_pin: oneTimePin,
			idp_ids: idpIds,
			session_duration: sessionDuration,
			bypass_machine_paths: bypassMachine
		};
		const p = path.trim();
		if (p && p !== '/') req.path = p;
		return req;
	}

	let previewOpen = $state(false);
	let previewReq = $state<AccessRequest | null>(null);
	let preview = $state<AccessPreview | null>(null);
	let previewLoading = $state(false);
	let previewError = $state<string | null>(null);
	let protecting = $state(false);
	let protectError = $state<string | null>(null);

	async function openPreview() {
		const req = buildRequest();
		previewReq = req;
		preview = null;
		previewError = null;
		protectError = null;
		previewOpen = true;
		previewLoading = true;
		try {
			preview = await zt.previewAccess(req);
		} catch (err) {
			previewError = errMsg(err, 'Could not preview this change');
			toast.error('Could not preview this change', { description: previewError });
		} finally {
			previewLoading = false;
		}
	}

	async function protect() {
		if (!previewReq) return;
		protecting = true;
		protectError = null;
		try {
			const res = await zt.protect(previewReq);
			toast.success(`${res.app.domain} is now protected by Cloudflare Access`);
			if (res.notes.length) lastNotes = { title: res.app.domain, notes: res.notes };
			previewOpen = false;
			hostChoice = '';
			hostCustom = '';
			path = '';
			await loadAccess();
		} catch (err) {
			protectError = errMsg(err, 'Could not protect this hostname');
			toast.error('Could not protect this hostname', { description: protectError });
		} finally {
			protecting = false;
		}
	}

	// ---------------------------------------------------------------- enforce
	let enforceOpen = $state(false);
	let enforcing = $state(false);
	let enforceError = $state<string | null>(null);

	function onEnforceToggle(v: boolean) {
		if (v) {
			enforceError = null;
			enforceOpen = true;
		} else {
			setEnforce(false);
		}
	}

	async function setEnforce(enabled: boolean) {
		enforcing = true;
		enforceError = null;
		try {
			access = await zt.setEnforce(enabled);
			toast.success(enabled ? 'The panel now requires Cloudflare Access' : 'The panel no longer requires Cloudflare Access');
			enforceOpen = false;
		} catch (err) {
			enforceError = errMsg(err, 'Could not change this setting');
			toast.error('Could not change this setting', { description: enforceError });
		} finally {
			enforcing = false;
		}
	}
</script>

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
			Cloudflare Access puts a sign-in page in front of a hostname. Only the people you allow (by email address, email
			domain, or your company login) get through; everyone else is stopped at Cloudflare before reaching this server.
		</p>
		<Button variant="outline" size="sm" onclick={refresh} disabled={refreshing || loading}>
			<RefreshCw class="mr-2 h-4 w-4 {refreshing ? 'animate-spin' : ''}" />
			Refresh
		</Button>
	</div>

	{#if lastNotes}
		<Alert.Root>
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
			<Alert.Description>{@render stringList(lastNotes.notes, '')}</Alert.Description>
		</Alert.Root>
	{/if}

	{#if loading}
		<div class="space-y-4">
			<Skeleton class="h-32" />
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
	{:else if status && !tokenConfigured}
		<Card.Root>
			<Card.Header>
				<Card.Title class="flex items-center gap-2"><KeyRound class="h-4 w-4" />Connect a Cloudflare API token first</Card.Title>
				<Card.Description>
					The panel uses its global Cloudflare API token, set under
					<a href={SETTINGS_HREF} class="font-medium text-primary underline-offset-4 hover:underline">Settings</a> → DNS tab →
					Global Cloudflare Token.
					For Access it needs Account → Access: Apps and Policies: Edit and Account → Access: Organizations, Identity
					Providers, and Groups: Read.
				</Card.Description>
			</Card.Header>
			<Card.Footer>
				<Button href={SETTINGS_HREF} variant="outline" size="sm"><ExternalLink class="mr-2 h-4 w-4" />Open Settings</Button>
			</Card.Footer>
		</Card.Root>
	{:else if status}
		{#if accessPerm && !accessPerm.ok}
			<Alert.Root class="border-amber-500/40 bg-amber-500/5" data-testid="zt-access-permission-warning">
				<KeyRound class="text-amber-600 dark:text-amber-400" />
				<Alert.Title>The Cloudflare token cannot manage Access yet</Alert.Title>
				<Alert.Description>
					<p>
						This is expected with a token made for DNS or Tunnel only. Edit the token in the Cloudflare dashboard (My
						Profile → API Tokens), add the permissions below, then press Refresh.
					</p>
					{#if accessPerm.missing.length}
						<ul class="ml-4 list-disc">
							{#each accessPerm.missing as m (m)}
								<li class="font-medium text-foreground">{m}</li>
							{/each}
						</ul>
					{/if}
					{#if accessPerm.detail}
						<p class="text-xs">Cloudflare said: <span class="font-mono">{accessPerm.detail}</span></p>
					{/if}
				</Alert.Description>
			</Alert.Root>
		{/if}

		{#if accessError && !access}
			<Alert.Root variant="destructive">
				<AlertTriangle />
				<Alert.Title>Could not load Cloudflare Access</Alert.Title>
				<Alert.Description>
					<p>{accessError}</p>
					<Button variant="outline" size="sm" class="mt-2" onclick={refresh}>Try again</Button>
				</Alert.Description>
			</Alert.Root>
		{:else if access && !access.team_domain}
			<Card.Root data-testid="zt-access-not-setup">
				<Card.Header>
					<Card.Title class="flex items-center gap-2"><Info class="h-4 w-4" />Turn on Zero Trust in Cloudflare first</Card.Title>
					<Card.Description>
						Cloudflare Access is part of Cloudflare Zero Trust, which has to be switched on once in the Cloudflare
						dashboard (Zero Trust in the left menu → choose a team name and the Free plan; no payment is charged for up to
						50 users). Then press Refresh here.
					</Card.Description>
				</Card.Header>
				<Card.Content class="text-sm text-muted-foreground">
					The API token also needs Account → Access: Apps and Policies: Edit and Account → Access: Organizations, Identity
					Providers, and Groups: Read.
				</Card.Content>
				<Card.Footer>
					<Button href="https://one.dash.cloudflare.com/" target="_blank" rel="noopener noreferrer" variant="outline" size="sm">
						<ExternalLink class="mr-2 h-4 w-4" />Open Cloudflare Zero Trust
					</Button>
				</Card.Footer>
			</Card.Root>
		{:else if access}
			<p class="text-sm text-muted-foreground">
				Zero Trust team: <span class="font-mono text-foreground">{access.team_domain}</span>
			</p>

			<!-- Existing apps -->
			<Card.Root data-testid="zt-access-apps">
				<Card.Header>
					<Card.Title class="flex items-center gap-2"><ShieldCheck class="h-4 w-4" />Protected hostnames</Card.Title>
					<Card.Description>
						Access applications in your Cloudflare account. The panel only removes the ones it created.
					</Card.Description>
				</Card.Header>
				<Card.Content>
					{#if access.apps.length === 0}
						<p class="text-sm text-muted-foreground">Nothing is protected by Cloudflare Access yet.</p>
					{:else}
						<div class="overflow-x-auto rounded-md border">
							<Table.Root>
								<Table.Header>
									<Table.Row>
										<Table.Head>Application</Table.Head>
										<Table.Head>Who can sign in</Table.Head>
										<Table.Head>Kept reachable</Table.Head>
										<Table.Head class="w-0"></Table.Head>
									</Table.Row>
								</Table.Header>
								<Table.Body>
									{#each access.apps as app (app.id)}
										<Table.Row data-testid="zt-access-app" data-domain={app.domain}>
											<Table.Cell class="align-top">
												<div class="font-medium">{app.name}</div>
												<div class="font-mono text-xs break-all text-muted-foreground">{app.domain}</div>
												<div class="mt-1 flex flex-wrap gap-1">
													{#if app.matches}
														<Badge variant="outline" class={BLUE}>{kindLabel[app.matches]}</Badge>
													{/if}
													{#if app.managed}
														<Badge variant="outline" class={GREEN}>Managed by panel</Badge>
													{:else}
														<Badge variant="outline" class={GREY}>Created elsewhere</Badge>
													{/if}
												</div>
											</Table.Cell>
											<Table.Cell class="align-top text-sm">
												{#if app.policies.length === 0}
													<span class="text-muted-foreground">No policies</span>
												{:else}
													<ul class="space-y-1">
														{#each app.policies as p, i (p.id ?? i)}
															<li>
																<span class="font-medium capitalize">{p.decision}</span>:
																<span class="text-muted-foreground">{p.include || p.name}</span>
															</li>
														{/each}
													</ul>
												{/if}
											</Table.Cell>
											<Table.Cell class="align-top text-xs">
												{#if app.bypass_paths.length}
													<span class="font-mono">{app.bypass_paths.join(', ')}</span>
												{:else}
													<span class="text-muted-foreground">—</span>
												{/if}
											</Table.Cell>
											<Table.Cell class="text-right align-top">
												{#if app.managed}
													<Button
														variant="ghost"
														size="sm"
														class="text-destructive hover:text-destructive"
														onclick={() => askRemove(app)}
														aria-label="Remove protection from {app.domain}"
													>
														<Trash2 class="h-4 w-4" />
													</Button>
												{/if}
											</Table.Cell>
										</Table.Row>
									{/each}
								</Table.Body>
							</Table.Root>
						</div>
					{/if}
				</Card.Content>
			</Card.Root>

			<!-- Protect form -->
			<Card.Root data-testid="zt-access-protect">
				<Card.Header>
					<Card.Title>Protect a hostname</Card.Title>
					<Card.Description>You will see what changes in Cloudflare before anything is created.</Card.Description>
				</Card.Header>
				<Card.Content class="space-y-4">
					<div class="grid gap-4 md:grid-cols-2">
						<div class="grid gap-1.5">
							<Label for="zt-acc-host">Hostname</Label>
							<Select.Root type="single" value={hostChoice} onValueChange={(v) => (hostChoice = v)}>
								<Select.Trigger id="zt-acc-host" class="w-full">
									<span class="truncate">{hostLabel(hostChoice)}</span>
								</Select.Trigger>
								<Select.Content>
									{#each candidates as c (c.hostname)}
										<Select.Item value={c.hostname}>{c.hostname} ({kindLabel[c.kind]})</Select.Item>
									{/each}
									<Select.Item value={CUSTOM}>Another hostname…</Select.Item>
								</Select.Content>
							</Select.Root>
							{#if hostChoice === CUSTOM}
								<Input bind:value={hostCustom} placeholder="app.example.com" aria-label="Hostname" />
							{/if}
							{#if candidatesNote}
								<p class="text-xs text-muted-foreground">{candidatesNote}</p>
							{/if}
						</div>
						<div class="grid gap-1.5">
							<Label for="zt-acc-path">Path <span class="font-normal text-muted-foreground">(optional)</span></Label>
							<Input id="zt-acc-path" bind:value={path} placeholder="/wp-admin" />
							<p class="text-xs text-muted-foreground">Leave empty to protect the whole hostname.</p>
						</div>
					</div>

					{#if isPanelHost}
						<Alert.Root class="border-sky-500/40 bg-sky-500/5">
							<Info class="text-sky-600 dark:text-sky-400" />
							<Alert.Title>Protecting the panel</Alert.Title>
							<Alert.Description>
								<p>
									The panel login still applies after Cloudflare Access: two locks, one at Cloudflare and one in the panel.
								</p>
								<p>
									Scripts that call the panel's REST API with API keys on this hostname will be stopped by Cloudflare. Give
									them a Cloudflare service token, or let them use a hostname that is not protected.
								</p>
							</Alert.Description>
						</Alert.Root>
					{/if}

					<div class="grid gap-4 md:grid-cols-2">
						<div class="grid gap-1.5">
							<Label for="zt-acc-emails">Allowed email addresses</Label>
							<Textarea id="zt-acc-emails" bind:value={emailsText} rows={3} placeholder={'alice@example.com\nbob@example.com'} />
							<p class="text-xs text-muted-foreground">One per line or separated by commas.</p>
						</div>
						<div class="grid gap-1.5">
							<Label for="zt-acc-domains">Allowed email domains</Label>
							<Textarea id="zt-acc-domains" bind:value={domainsText} rows={3} placeholder="example.com" />
							<p class="text-xs text-muted-foreground">Everyone with an address at these domains.</p>
						</div>
					</div>

					<fieldset class="space-y-2">
						<legend class="mb-1 text-sm font-medium">How people sign in</legend>
						<div class="flex items-start gap-2">
							<Checkbox id="zt-acc-otp" bind:checked={oneTimePin} />
							<div class="grid gap-0.5">
								<Label for="zt-acc-otp" class="font-normal">One-time PIN</Label>
								<p class="text-xs text-muted-foreground">Cloudflare emails a code to the allowed address. Works without any setup.</p>
							</div>
						</div>
						{#each access.identity_providers as idp (idp.id)}
							<div class="flex items-start gap-2">
								<Checkbox
									id="zt-acc-idp-{idp.id}"
									checked={idpIds.includes(idp.id)}
									onCheckedChange={(v) => toggleIdp(idp.id, v === true)}
								/>
								<Label for="zt-acc-idp-{idp.id}" class="font-normal">
									{idp.name} <span class="text-xs text-muted-foreground">({idp.type})</span>
								</Label>
							</div>
						{/each}
					</fieldset>

					<div class="grid gap-4 md:grid-cols-2 md:items-start">
						<div class="grid gap-1.5">
							<Label for="zt-acc-session">Stay signed in for</Label>
							<Select.Root type="single" value={sessionDuration} onValueChange={(v) => v && (sessionDuration = v)}>
								<Select.Trigger id="zt-acc-session" class="w-full">
									<span>{durationLabel(sessionDuration)}</span>
								</Select.Trigger>
								<Select.Content>
									{#each durations as d (d.value)}
										<Select.Item value={d.value}>{d.label}</Select.Item>
									{/each}
								</Select.Content>
							</Select.Root>
						</div>
						<div class="flex items-start gap-2 pt-1 md:pt-7">
							<Checkbox id="zt-acc-bypass" bind:checked={bypassMachine} />
							<div class="grid gap-0.5">
								<Label for="zt-acc-bypass" class="font-normal">
									Keep MCP, deploy webhooks, OAuth and Let's Encrypt paths reachable
								</Label>
								<Tooltip.Root>
									<Tooltip.Trigger>
										<span class="w-fit cursor-help border-b border-dashed border-muted-foreground text-xs text-muted-foreground">
											Which paths?
										</span>
									</Tooltip.Trigger>
									<Tooltip.Content>
										<div class="max-w-xs space-y-0.5 text-xs">
											<p>These are used by programs, not people, and cannot sign in:</p>
											{#each access.machine_paths as mp (mp)}
												<p class="font-mono">{mp}</p>
											{/each}
										</div>
									</Tooltip.Content>
								</Tooltip.Root>
							</div>
						</div>
					</div>
				</Card.Content>
				<Card.Footer class="flex flex-col items-start gap-2 sm:flex-row sm:items-center">
					<Button onclick={openPreview} disabled={!!formProblem || (accessPerm ? !accessPerm.ok : false)}>
						<ShieldCheck class="mr-2 h-4 w-4" />Preview protection
					</Button>
					{#if formProblem && (hostChoice || emailsText || domainsText)}
						<span class="text-xs text-muted-foreground">{formProblem}</span>
					{/if}
				</Card.Footer>
			</Card.Root>

			<!-- Enforce -->
			<Card.Root data-testid="zt-access-enforce">
				<Card.Header>
					<div class="flex items-start justify-between gap-4">
						<div>
							<Card.Title>Require Cloudflare Access for the panel</Card.Title>
							<Card.Description>
								The panel itself rejects any request that did not pass Cloudflare Access, so nobody can go around
								Cloudflare by reaching the server's address directly.
							</Card.Description>
						</div>
						<Switch
							aria-label="Require Cloudflare Access for the panel"
							bind:checked={() => access?.enforce_panel ?? false, (v) => onEnforceToggle(v)}
							disabled={enforcing || (!access.enforce_panel && (!access.enforce_available || !access.request_has_access_jwt))}
						/>
					</div>
				</Card.Header>
				<Card.Content class="text-sm text-muted-foreground">
					{#if access.enforce_panel}
						<p class="text-emerald-700 dark:text-emerald-400">On. Machine paths (MCP, webhooks, OAuth, Let's Encrypt) are still accepted.</p>
					{:else if !access.enforce_available}
						<p>Available once the panel hostname is protected above.</p>
					{:else if !access.request_has_access_jwt}
						<p>
							To turn this on, open the panel through its protected hostname, sign in via Cloudflare Access, then come back
							here. This makes sure you cannot lock yourself out.
						</p>
					{:else}
						<p>You are signed in through Cloudflare Access, so this can be turned on safely.</p>
					{/if}
				</Card.Content>
			</Card.Root>
		{/if}
	{/if}
</div>

<!-- Access preview -->
<Dialog.Root bind:open={previewOpen}>
	<Dialog.Content class="sm:max-w-xl">
		<Dialog.Header>
			<Dialog.Title>Protect {previewReq?.hostname}{previewReq?.path ?? ''}?</Dialog.Title>
			<Dialog.Description>Nothing changes in Cloudflare until you confirm.</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-4">
			{#if previewLoading}
				<p class="flex items-center gap-2 text-sm text-muted-foreground"><Loader2 class="h-4 w-4 animate-spin" />Checking Cloudflare…</p>
			{:else if previewError}
				<p class="text-sm text-destructive">{previewError}</p>
				<Button variant="outline" size="sm" onclick={openPreview}>Try again</Button>
			{:else if preview}
				<div>
					<p class="mb-1 text-sm font-medium">{preview.blocked ? 'This cannot be done right now:' : 'What will happen:'}</p>
					{@render stringList(preview.actions, preview.blocked ? 'text-destructive' : '')}
				</div>
				{#if preview.warnings.length}
					<div class="rounded-md border border-amber-500/40 bg-amber-500/5 p-3 text-amber-800 dark:text-amber-300">
						<p class="mb-1 flex items-center gap-1.5 text-sm font-medium"><AlertTriangle class="h-4 w-4" />Please note</p>
						{@render stringList(preview.warnings, '')}
					</div>
				{/if}
			{/if}
			{#if protectError}
				<p class="text-sm text-destructive">{protectError}</p>
			{/if}
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (previewOpen = false)} disabled={protecting}>Cancel</Button>
			<Button onclick={protect} disabled={!preview || preview.blocked || previewLoading || protecting}>
				{#if protecting}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{/if}
				Protect
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<ConfirmDialog
	bind:open={removeOpen}
	title="Remove Cloudflare Access from {removeTarget?.domain ?? 'this hostname'}?"
	description="The Access application and its bypass rules are deleted in Cloudflare. Anyone who can reach the hostname gets through to the site again (its own login still applies)."
	confirmLabel="Remove protection"
	onConfirm={removeApp}
/>

<!-- Enforce confirm -->
<AlertDialog.Root bind:open={enforceOpen}>
	<AlertDialog.Content>
		<AlertDialog.Header>
			<AlertDialog.Title>Require Cloudflare Access for the panel?</AlertDialog.Title>
			<AlertDialog.Description>
				The panel will reject every request that did not pass Cloudflare Access, including ones made to the server's IP
				address directly. MCP, deploy webhooks, OAuth and Let's Encrypt paths are still accepted.
			</AlertDialog.Description>
		</AlertDialog.Header>
		<div class="space-y-2 text-sm">
			<p class="rounded-md border border-amber-500/40 bg-amber-500/5 p-2 text-amber-800 dark:text-amber-300">
				If Cloudflare Access ever locks you out, someone with SSH access to the server can turn this off again
				{#if access?.recovery_command}with:{:else}with the recovery command from the Cloudflare Zero Trust guide in the documentation.{/if}
			</p>
			{#if access?.recovery_command}
				<pre class="overflow-x-auto rounded-md bg-muted p-2 font-mono text-xs">{access.recovery_command}</pre>
			{/if}
			{#if enforceError}
				<p class="text-destructive">{enforceError}</p>
			{/if}
		</div>
		<AlertDialog.Footer>
			<AlertDialog.Cancel disabled={enforcing}>Cancel</AlertDialog.Cancel>
			<Button onclick={() => setEnforce(true)} disabled={enforcing}>
				{#if enforcing}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{/if}
				Require Access
			</Button>
		</AlertDialog.Footer>
	</AlertDialog.Content>
</AlertDialog.Root>
