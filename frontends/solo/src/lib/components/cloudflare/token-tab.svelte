<script lang="ts">
	import { toast } from 'svelte-sonner';
	import {
		AlertTriangle,
		CheckCircle2,
		CircleHelp,
		Copy,
		ExternalLink,
		KeyRound,
		Loader2,
		RefreshCw,
		XCircle
	} from '@lucide/svelte';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Alert from '$lib/components/ui/alert';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import {
		cloudflareZonesApi as cfApi,
		type CfTokenReport
	} from '$lib/api/cloudflare';

	let {
		tokenSet = true
	}: { tokenSet?: boolean } = $props();

	const GREEN = 'border-transparent bg-emerald-500/15 text-emerald-700 dark:text-emerald-400';
	const AMBER = 'border-transparent bg-amber-500/15 text-amber-700 dark:text-amber-400';
	const RED = 'border-transparent bg-red-500/15 text-red-700 dark:text-red-400';
	const GREY = 'border-transparent bg-muted text-muted-foreground';

	let report = $state<CfTokenReport | null>(null);
	let checking = $state(false);
	let error = $state<string | null>(null);
	let pasted = $state('');
	let pastedReport = $state<CfTokenReport | null>(null);
	let checkingPasted = $state(false);

	function errMsg(err: unknown, fallback: string): string {
		return err instanceof Error && err.message ? err.message : fallback;
	}

	async function check() {
		checking = true;
		error = null;
		try {
			report = await cfApi.tokenCheck({});
		} catch (err) {
			error = errMsg(err, 'Token check failed');
		} finally {
			checking = false;
		}
	}

	async function checkPasted() {
		if (!pasted.trim()) return;
		checkingPasted = true;
		try {
			pastedReport = await cfApi.tokenCheck({ token: pasted.trim() });
		} catch (err) {
			toast.error(errMsg(err, 'Token check failed'));
		} finally {
			checkingPasted = false;
		}
	}

	$effect(() => {
		void tokenSet;
		report = null;
		if (tokenSet) check();
	});

	async function copy(text: string) {
		try {
			await navigator.clipboard.writeText(text);
			toast.success('Copied');
		} catch {
			toast.error('Copy failed');
		}
	}

	function stateBadge(s: string) {
		return s === 'granted' ? GREEN : s === 'missing' ? RED : GREY;
	}
</script>

{#snippet reportView(r: CfTokenReport)}
	<div class="space-y-4">
		<div class="flex flex-wrap items-center gap-2">
			{#if r.valid && r.status === 'active' && !r.ip_blocked}
				<Badge class={GREEN}><CheckCircle2 class="h-3 w-3" />Valid and active</Badge>
			{:else if r.valid && r.ip_blocked}
				<Badge class={AMBER}><AlertTriangle class="h-3 w-3" />Valid, but blocked by its IP allowlist</Badge>
			{:else if r.valid}
				<Badge class={AMBER}><AlertTriangle class="h-3 w-3" />{r.status ?? 'not active'}</Badge>
			{:else}
				<Badge class={RED}><XCircle class="h-3 w-3" />Not accepted by Cloudflare</Badge>
			{/if}
			{#if r.token_kind}<Badge variant="outline">{r.token_kind === 'user' ? 'User token' : 'Account token'}</Badge>{/if}
			{#if r.zones_visible != null}<Badge variant="outline">{r.zones_visible} zones</Badge>{/if}
			{#if r.expires_on}<Badge variant="outline">expires {new Date(r.expires_on).toLocaleDateString()}</Badge>{/if}
		</div>

		{#each r.messages as m, i (i)}
			<Alert.Root variant={r.ip_blocked ? 'destructive' : 'default'}>
				<AlertTriangle class="h-4 w-4" />
				<Alert.Description>{m}</Alert.Description>
			</Alert.Root>
		{/each}

		<div>
			<h4 class="mb-2 text-sm font-medium">What the token covers</h4>
			<div class="grid gap-2 sm:grid-cols-2">
				{#each r.features as f (f.feature)}
					<div class="rounded-md border p-3">
						<div class="flex items-center justify-between gap-2">
							<span class="text-sm font-medium">{f.label}</span>
							{#if f.ok === true}
								<Badge class={GREEN}>ready</Badge>
							{:else if f.ok === false}
								<Badge class={RED}>missing permissions</Badge>
							{:else}
								<Badge class={GREY}>cannot confirm</Badge>
							{/if}
						</div>
						{#if f.missing.length}
							<p class="mt-1 text-xs text-red-700 dark:text-red-400">Add: {f.missing.join('; ')}</p>
						{/if}
						{#if f.unknown.length}
							<p class="mt-1 text-xs text-muted-foreground">Not verifiable: {f.unknown.join('; ')}</p>
						{/if}
					</div>
				{/each}
			</div>
		</div>

		<div>
			<h4 class="mb-2 text-sm font-medium">
				Permissions
				<span class="font-normal text-muted-foreground">
					({r.permissions_source === 'token_details'
						? "from the token's own details"
						: r.permissions_source === 'zone_permissions'
							? "from Cloudflare's per-zone permission list; account permissions by a read test"
							: 'not checked'})
				</span>
			</h4>
			<div class="rounded-md border">
				<Table.Root>
					<Table.Body>
						{#each r.permissions as p (p.id)}
							<Table.Row>
								<Table.Cell class="text-sm">{p.label}</Table.Cell>
								<Table.Cell><Badge class={stateBadge(p.state)}>{p.state}</Badge></Table.Cell>
								<Table.Cell class="text-xs text-muted-foreground">{p.detail ?? ''}</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			</div>
		</div>

		{#if r.ip_filter}
			<div class="text-sm">
				<span class="font-medium">IP allowlist:</span>
				{r.ip_filter.allowed.join(', ') || 'none'}
				{#if r.ip_filter.denied.length}<span class="text-muted-foreground"> · denied: {r.ip_filter.denied.join(', ')}</span>{/if}
			</div>
		{/if}
	</div>
{/snippet}

<div class="grid gap-6 lg:grid-cols-[1fr_380px]">
	<div class="space-y-6">
		<Card.Root>
			<Card.Header class="flex flex-row items-start justify-between gap-2">
				<div>
					<Card.Title class="flex items-center gap-2"><KeyRound class="h-4 w-4" />Token status</Card.Title>
					<Card.Description>
						The global Cloudflare token (Settings → DNS).
					</Card.Description>
				</div>
				{#if tokenSet}
					<Button variant="outline" size="sm" onclick={check} disabled={checking}>
						<RefreshCw class="mr-2 h-4 w-4 {checking ? 'animate-spin' : ''}" />Check again
					</Button>
				{/if}
			</Card.Header>
			<Card.Content>
				{#if !tokenSet}
					<p class="text-sm text-muted-foreground">
						No token is saved. Create one with the button on the right, check it below, then save it under
						<a class="underline" href="/admin/settings">Settings → DNS → Global Cloudflare Token</a>.
					</p>
				{:else if checking && !report}
					<div class="space-y-2">
						<Skeleton class="h-6 w-1/2" />
						<Skeleton class="h-24 w-full" />
					</div>
				{:else if error}
					<Alert.Root variant="destructive">
						<AlertTriangle class="h-4 w-4" />
						<Alert.Description>{error}</Alert.Description>
					</Alert.Root>
				{:else if report}
					{@render reportView(report)}
				{/if}
			</Card.Content>
		</Card.Root>

		<Card.Root>
			<Card.Header>
				<Card.Title>Check another token</Card.Title>
				<Card.Description>Paste a token to test it before saving it. It is not stored.</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-3">
				<div class="flex gap-2">
					<Label for="cf-test-token" class="sr-only">Cloudflare API token</Label>
					<Input id="cf-test-token" type="password" autocomplete="off" placeholder="Cloudflare API token" bind:value={pasted} />
					<Button onclick={checkPasted} disabled={checkingPasted || !pasted.trim()}>
						{#if checkingPasted}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{/if}Check
					</Button>
				</div>
				{#if pastedReport}
					{@render reportView(pastedReport)}
				{/if}
			</Card.Content>
		</Card.Root>
	</div>

	<div class="space-y-6">
		<Card.Root>
			<Card.Header>
				<Card.Title>Create a token</Card.Title>
				<Card.Description>
					Opens Cloudflare’s “Create Custom Token” page with Zone → Zone → Read and Zone → DNS → Edit
					pre-filled.
				</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-3">
				{@const r = report ?? pastedReport}
				<Button
					href={r?.create_token_url ??
						'https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22dns%22%2C%22type%22%3A%22edit%22%7D%5D&accountId=%2A&zoneId=all&name=Amira%20Solo'}
					target="_blank"
					rel="noopener noreferrer"
					class="w-full"
				>
					<ExternalLink class="mr-2 h-4 w-4" />Create token in Cloudflare
				</Button>
				<p class="text-xs text-muted-foreground">
					If the permission rows look empty when the page opens, click “Edit token” and come back — a known
					Cloudflare display glitch; the permissions are there.
				</p>
				{#if r?.guide?.length}
					<ol class="list-decimal space-y-1.5 pl-5 text-sm">
						{#each r.guide as step, i (i)}<li>{step}</li>{/each}
					</ol>
				{/if}
			</Card.Content>
		</Card.Root>

		<Card.Root>
			<Card.Header>
				<Card.Title class="flex items-center gap-2">
					This server’s addresses
					<span title="Cloudflare answers 9109 “Cannot use the access token from location” when a token’s IP allowlist misses the address the panel calls from."><CircleHelp class="h-4 w-4 text-muted-foreground" /></span>
				</Card.Title>
				<Card.Description>
					If the token has an IP allowlist, it must contain BOTH — the panel calls Cloudflare over IPv6 when
					the server has it, so an IPv4-only list fails with error 9109.
				</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-2">
				{@const eg = (report ?? pastedReport)?.egress}
				{#if !eg}
					<p class="text-sm text-muted-foreground">Run a check to see them.</p>
				{:else}
					{#each [['IPv4', eg.ipv4], ['IPv6', eg.ipv6]] as [label, ip] (label)}
						<div class="flex items-center justify-between gap-2 rounded-md border px-3 py-2">
							<div>
								<div class="text-xs text-muted-foreground">{label}</div>
								<div class="font-mono text-sm">{ip ?? 'none (no route)'}</div>
							</div>
							{#if ip}
								<Button variant="ghost" size="icon" aria-label="Copy {label}" onclick={() => copy(ip)}>
									<Copy class="h-4 w-4" />
								</Button>
							{/if}
						</div>
					{/each}
					{#if report?.blocked_ip}
						<p class="text-xs text-red-700 dark:text-red-400">Cloudflare saw the panel as {report.blocked_ip}.</p>
					{/if}
				{/if}
			</Card.Content>
		</Card.Root>
	</div>
</div>
