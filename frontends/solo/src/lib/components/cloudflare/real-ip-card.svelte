<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { AlertTriangle, CheckCircle2, Fingerprint, RefreshCw } from '@lucide/svelte';
	import * as Card from '$lib/components/ui/card';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Switch } from '$lib/components/ui/switch';
	import { relativeTime } from '$lib/utils/format';
	import { cloudflareZeroTrustApi as zt, type ZtRealIp } from '$lib/api/cloudflare-zero-trust';

	function errMsg(err: unknown, fallback: string): string {
		return err instanceof Error && err.message ? err.message : fallback;
	}

	const GREEN = 'border-transparent bg-emerald-500/15 text-emerald-700 dark:text-emerald-400';
	const AMBER = 'border-transparent bg-amber-500/15 text-amber-700 dark:text-amber-400';
	const GREY = 'border-transparent bg-muted text-muted-foreground';

	let realIp = $state<ZtRealIp | null>(null);
	let loading = $state(true);
	let error = $state<string | null>(null);
	let saving = $state(false);
	let refreshing = $state(false);

	onMount(() => {
		load();
	});

	async function load() {
		try {
			realIp = (await zt.status()).real_ip;
			error = null;
		} catch (err) {
			error = errMsg(err, 'Could not load the real visitor IP settings');
			toast.error('Could not load the real visitor IP settings', { description: error });
		} finally {
			loading = false;
		}
	}

	async function setEnabled(enabled: boolean) {
		saving = true;
		try {
			realIp = await zt.setRealIp(enabled);
			toast.success(enabled ? 'Real visitor IPs turned on' : 'Real visitor IPs turned off');
		} catch (err) {
			toast.error('Could not change this setting', { description: errMsg(err, 'Unknown error') });
		} finally {
			saving = false;
		}
	}

	async function refreshRanges() {
		refreshing = true;
		try {
			realIp = await zt.refreshRealIp();
			toast.success("Cloudflare's address list is up to date");
		} catch (err) {
			toast.error("Could not fetch Cloudflare's address list", { description: errMsg(err, 'Unknown error') });
		} finally {
			refreshing = false;
		}
	}
</script>

<Card.Root data-testid="zt-real-ip">
	<Card.Header>
		<div class="flex items-start justify-between gap-4">
			<div>
				<Card.Title class="flex items-center gap-2"><Fingerprint class="h-4 w-4" />Real visitor IPs</Card.Title>
				<Card.Description class="mt-1 max-w-3xl">
					Behind Cloudflare (proxied DNS or a Tunnel) the web server, firewall and panel logs would otherwise see
					Cloudflare's addresses instead of your visitors'. With this on, they use the visitor address Cloudflare sends in
					the CF-Connecting-IP header, which is only believed when the request really comes from Cloudflare's published
					address ranges (and from cloudflared on 127.0.0.1 while a tunnel is set up), so nobody can fake it.
				</Card.Description>
			</div>
			{#if realIp}
				<div class="flex shrink-0 items-center gap-2 pt-1">
					<Label for="zt-real-ip-switch" class="text-sm">{realIp.enabled ? 'On' : 'Off'}</Label>
					<Switch
						id="zt-real-ip-switch"
						bind:checked={() => realIp?.enabled ?? false, (v) => setEnabled(v)}
						disabled={saving}
					/>
				</div>
			{/if}
		</div>
	</Card.Header>
	<Card.Content>
		{#if loading}
			<Skeleton class="h-16" />
		{:else if error && !realIp}
			<div class="space-y-2">
				<p class="text-sm text-destructive">{error}</p>
				<Button variant="outline" size="sm" onclick={load}>Try again</Button>
			</div>
		{:else if realIp}
			<dl class="grid gap-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
				<div>
					<dt class="text-muted-foreground">Cloudflare address ranges</dt>
					<dd class="font-medium">{realIp.ranges_v4} IPv4 · {realIp.ranges_v6} IPv6</dd>
				</div>
				<div>
					<dt class="text-muted-foreground">List source</dt>
					<dd class="font-medium">
						{#if realIp.source === 'cloudflare' && realIp.fetched_at}
							Fetched from cloudflare.com {relativeTime(realIp.fetched_at)}
						{:else}
							Built into the panel
						{/if}
					</dd>
				</div>
				<div>
					<dt class="mb-1 text-muted-foreground">Web server</dt>
					<dd>
						{#if realIp.web_server_applied}
							<Badge variant="outline" class={GREEN}><CheckCircle2 />Applied</Badge>
						{:else if realIp.enabled}
							<Badge variant="outline" class={AMBER}><AlertTriangle />Not applied yet</Badge>
						{:else}
							<Badge variant="outline" class={GREY}>Not in use</Badge>
						{/if}
					</dd>
				</div>
				<div>
					<dt class="mb-1 text-muted-foreground">Tunnel (127.0.0.1)</dt>
					<dd>
						{#if realIp.trusts_tunnel}
							<Badge variant="outline" class={GREEN}><CheckCircle2 />Trusted</Badge>
						{:else}
							<Badge variant="outline" class={GREY}>Not trusted (no tunnel)</Badge>
						{/if}
					</dd>
				</div>
			</dl>
		{/if}
	</Card.Content>
	{#if realIp}
		<Card.Footer>
			<Button variant="outline" size="sm" onclick={refreshRanges} disabled={refreshing}>
				<RefreshCw class="mr-2 h-4 w-4 {refreshing ? 'animate-spin' : ''}" />Refresh now
			</Button>
		</Card.Footer>
	{/if}
</Card.Root>
