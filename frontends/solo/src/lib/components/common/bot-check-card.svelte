<script lang="ts">
	// Settings → Security: the admin's own Cloudflare Turnstile keys for the
	// optional bot check on the login page.
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { api } from '$lib/api/client';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import * as Card from '$lib/components/ui/card';

	interface State {
		site_key: string;
		secret_key_set: boolean;
		enabled: boolean;
		failures_before_check: number;
		window_minutes: number;
	}

	let current = $state<State | null>(null);
	let siteKey = $state('');
	let secretKey = $state('');
	let saving = $state(false);

	async function load() {
		try {
			current = await api.get<State>('/admin/settings/bot-check');
			siteKey = current.site_key;
			secretKey = '';
		} catch {
			current = null;
		}
	}

	onMount(load);

	async function save() {
		saving = true;
		try {
			await api.put('/admin/settings/bot-check', {
				site_key: siteKey.trim(),
				secret_key: secretKey.trim() || undefined
			});
			toast.success(siteKey.trim() ? 'Bot check saved' : 'Bot check turned off');
			await load();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not save the bot check');
		} finally {
			saving = false;
		}
	}

	async function turnOff() {
		siteKey = '';
		secretKey = '';
		await save();
	}
</script>

<Card.Root id="bot-check">
	<Card.Header>
		<Card.Title class="flex items-center gap-2">
			Login bot check
			{#if current}
				<Badge variant={current.enabled ? 'default' : 'secondary'}>
					{current.enabled ? 'On' : 'Off'}
				</Badge>
			{/if}
		</Card.Title>
		<Card.Description>
			Asks an address that keeps failing to sign in to pass a Cloudflare Turnstile check before
			its next try. People who type their password right never see it. Optional: it needs your
			own free Turnstile keys, and the browser must be able to reach Cloudflare.
		</Card.Description>
	</Card.Header>
	<Card.Content class="space-y-4">
		<div class="space-y-2">
			<Label for="turnstile-site-key">Site key</Label>
			<Input id="turnstile-site-key" bind:value={siteKey} placeholder="0x4AAAAAAA…" autocomplete="off" />
		</div>
		<div class="space-y-2">
			<Label for="turnstile-secret-key">Secret key</Label>
			<Input
				id="turnstile-secret-key"
				type="password"
				bind:value={secretKey}
				placeholder={current?.secret_key_set ? 'Saved. Leave empty to keep it.' : '0x4AAAAAAA…'}
				autocomplete="off"
			/>
		</div>
		<p class="text-xs text-muted-foreground">
			Create a widget in the Cloudflare dashboard under Turnstile, add this panel's host name to
			it, and copy both keys here.
			{#if current}
				The check appears after {current.failures_before_check} failed sign-ins from one address
				within {current.window_minutes} minutes. Passkey sign-in is not affected.
			{/if}
		</p>
	</Card.Content>
	<Card.Footer class="gap-2">
		<Button onclick={save} disabled={saving || !siteKey.trim() || (!secretKey.trim() && !current?.secret_key_set)}>
			{saving ? 'Saving…' : 'Save'}
		</Button>
		{#if current?.enabled}
			<Button variant="outline" onclick={turnOff} disabled={saving}>Turn off</Button>
		{/if}
	</Card.Footer>
</Card.Root>
