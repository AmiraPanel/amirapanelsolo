<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { KeyRound, Trash2, Plus } from '@lucide/svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import * as Card from '$lib/components/ui/card';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import {
		passkeyApi,
		registerPasskey,
		passkeysSupported,
		defaultPasskeyName,
		passkeyErrorMessage,
		type PasskeyRow
	} from '$lib/passkeys';

	let passkeys = $state<PasskeyRow[]>([]);
	let loading = $state(true);
	let supported = $state(false);
	let adding = $state(false);
	let showForm = $state(false);
	let name = $state('');
	let password = $state('');
	let totpCode = $state('');
	let removeTarget = $state<PasskeyRow | null>(null);
	let removeOpen = $state(false);

	const here = typeof window !== 'undefined' ? window.location.hostname : '';

	onMount(async () => {
		supported = passkeysSupported();
		try {
			passkeys = await passkeyApi.list();
		} catch {
			// The list is optional; the card still explains passkeys.
		} finally {
			loading = false;
		}
	});

	function openForm() {
		name = defaultPasskeyName();
		password = '';
		totpCode = '';
		showForm = true;
	}

	async function add() {
		adding = true;
		try {
			const row = await registerPasskey(name.trim() || defaultPasskeyName(), password, totpCode.trim());
			passkeys = [...passkeys, row];
			showForm = false;
			password = '';
			totpCode = '';
			toast.success('Passkey added. You can now sign in with it.');
		} catch (err) {
			toast.error(passkeyErrorMessage(err));
		} finally {
			adding = false;
		}
	}

	async function remove() {
		if (!removeTarget) return;
		const target = removeTarget;
		try {
			await passkeyApi.remove(target.id);
			passkeys = passkeys.filter((p) => p.id !== target.id);
			toast.success('Passkey removed');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not remove the passkey');
		} finally {
			removeTarget = null;
		}
	}

	function day(value: string | null): string {
		return value ? new Date(value).toLocaleDateString() : 'never';
	}
</script>

<Card.Root>
	<Card.Header>
		<Card.Title class="flex items-center gap-2">
			<KeyRound class="h-5 w-5" />
			Passkeys
		</Card.Title>
		<Card.Description>
			Sign in with your fingerprint, face or device PIN instead of a password and code. Your
			password keeps working.
		</Card.Description>
	</Card.Header>
	<Card.Content class="space-y-4">
		{#if loading}
			<p class="text-sm text-muted-foreground">Loading…</p>
		{:else if passkeys.length === 0}
			<p class="text-sm text-muted-foreground">No passkeys yet.</p>
		{:else}
			<ul class="divide-y rounded-md border">
				{#each passkeys as passkey (passkey.id)}
					<li class="flex items-center justify-between gap-3 p-3">
						<div class="min-w-0">
							<p class="truncate text-sm font-medium">{passkey.name}</p>
							<p class="text-xs text-muted-foreground">
								{passkey.rp_id} · added {day(passkey.created_at)} · last used {day(passkey.last_used_at)}
							</p>
						</div>
						<Button
							variant="ghost"
							size="icon"
							aria-label="Remove passkey {passkey.name}"
							onclick={() => {
								removeTarget = passkey;
								removeOpen = true;
							}}
						>
							<Trash2 class="h-4 w-4" />
						</Button>
					</li>
				{/each}
			</ul>
		{/if}

		{#if !supported}
			<p class="text-sm text-muted-foreground">
				To add a passkey, open the panel by its secure host name (https://…, not an IP address) in
				a browser that supports passkeys.
			</p>
		{:else if showForm}
			<div class="space-y-4 rounded-md border p-4">
				<div class="space-y-2">
					<Label for="passkey-name">Name</Label>
					<Input id="passkey-name" bind:value={name} maxlength={100} />
				</div>
				<div class="space-y-2">
					<Label for="passkey-password">Current password</Label>
					<Input
						id="passkey-password"
						type="password"
						bind:value={password}
						autocomplete="current-password"
					/>
				</div>
				<div class="space-y-2">
					<Label for="passkey-totp">Authenticator code (only if two-factor sign-in is on)</Label>
					<Input
						id="passkey-totp"
						bind:value={totpCode}
						inputmode="numeric"
						autocomplete="one-time-code"
						maxlength={6}
					/>
				</div>
				<p class="text-xs text-muted-foreground">
					The passkey works on {here} only. If you also open the panel under another name, add a
					passkey there too.
				</p>
				<div class="flex gap-2">
					<Button onclick={add} disabled={adding || !password}>
						{adding ? 'Waiting for your device…' : 'Create passkey'}
					</Button>
					<Button variant="outline" onclick={() => (showForm = false)} disabled={adding}>
						Cancel
					</Button>
				</div>
			</div>
		{/if}
	</Card.Content>
	{#if supported && !showForm && !loading}
		<Card.Footer>
			<Button onclick={openForm} disabled={passkeys.length >= 10}>
				<Plus class="mr-2 h-4 w-4" />
				Add a passkey
			</Button>
		</Card.Footer>
	{/if}
</Card.Root>

<ConfirmDialog
	bind:open={removeOpen}
	title="Remove this passkey?"
	description={`"${removeTarget?.name ?? ''}" will no longer sign in to this panel. You can add it again later.`}
	confirmLabel="Remove"
	onConfirm={remove}
/>
