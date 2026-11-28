<script lang="ts">
	// "Send this website to a local app": every request to the domain goes to
	// http://127.0.0.1:<port> (a service the panel did not start). Admin only.
	import { toast } from 'svelte-sonner';
	import { AlertTriangle, Loader2 } from '@lucide/svelte';
	import { localProxyApi, type LocalProxyStatus } from '$lib/api/local-proxy';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Switch } from '$lib/components/ui/switch';
	import * as Card from '$lib/components/ui/card';

	let { domainId }: { domainId: string } = $props();

	let status = $state<LocalProxyStatus | null>(null);
	let loadError = $state('');
	let port = $state('');
	let saving = $state(false);

	const message = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback);

	async function load() {
		try {
			status = await localProxyApi.get(domainId);
			loadError = '';
			if (status.port) port = String(status.port);
		} catch (e) {
			loadError = message(e, 'Could not read the setting');
		}
	}

	$effect(() => {
		if (domainId) load();
	});

	async function save(on: boolean) {
		saving = true;
		try {
			if (on) {
				const n = Number(port);
				if (!Number.isInteger(n)) {
					toast.error('Enter the port of the app (a number from 1024 to 65535).');
					return;
				}
				status = await localProxyApi.set(domainId, n);
				toast.success(`The website now goes to 127.0.0.1:${n}`);
				for (const w of status.warnings) toast.warning(w);
			} else {
				status = await localProxyApi.clear(domainId);
				toast.success('The website serves its files again');
			}
		} catch (e) {
			toast.error(message(e, 'The change was not made'));
		} finally {
			saving = false;
		}
	}

	const portChanged = $derived(status?.enabled === true && String(status.port) !== port.trim());
</script>

<Card.Root data-testid="local-proxy">
	<Card.Header>
		<Card.Title>Send this website to a local app</Card.Title>
		<Card.Description>
			Every request to this domain (WebSocket too) goes to an app on this server at
			http://127.0.0.1:&lt;port&gt;, for example a Docker Compose app or a service you started
			yourself. The certificate and redirects are kept; the website's files are not served while
			this is on.
		</Card.Description>
	</Card.Header>
	<Card.Content class="space-y-4">
		{#if loadError}
			<p class="text-sm text-destructive">{loadError}</p>
		{:else if !status}
			<Loader2 class="h-4 w-4 animate-spin text-muted-foreground" />
		{:else}
			<div class="flex flex-wrap items-end gap-4">
				<div class="grid gap-2">
					<Label for="local-proxy-port">Port on 127.0.0.1</Label>
					<Input
						id="local-proxy-port"
						inputmode="numeric"
						placeholder="18877"
						class="w-36"
						bind:value={port}
						disabled={saving || (!status.enabled && !!status.blocked_by)}
					/>
				</div>
				<div class="flex items-center gap-2 pb-2">
					<Switch
						id="local-proxy-on"
						checked={status.enabled}
						disabled={saving || (!status.enabled && (!!status.blocked_by || !port.trim()))}
						onCheckedChange={(v) => save(v)}
					/>
					<Label for="local-proxy-on">{status.enabled ? 'On' : 'Off'}</Label>
				</div>
				{#if portChanged}
					<Button size="sm" disabled={saving} onclick={() => save(true)}>Change port</Button>
				{/if}
			</div>
			<p class="text-sm text-muted-foreground">{status.what_visitors_get}</p>
			{#if status.blocked_by}
				<p class="text-sm text-muted-foreground">{status.blocked_by}</p>
			{/if}
			{#each [...status.warnings, ...status.hand_written_files] as w (w)}
				<p class="flex items-start gap-2 text-sm text-amber-700 dark:text-amber-400">
					<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
					<span>{w}</span>
				</p>
			{/each}
		{/if}
	</Card.Content>
</Card.Root>
