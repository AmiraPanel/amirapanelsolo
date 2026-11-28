<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { Link2Off, Loader2, Mail } from '@lucide/svelte';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import { branding, type BrandingState } from '$lib/stores/branding';
	import { webmailApi, WebmailApiError } from '$lib/api/webmail';

	/**
	 * One-click webmail from the panel: `/webmail/sso#<token>`. The token is
	 * in the fragment so it never reaches a server log or a Referer; it is
	 * read once, wiped from the address bar and history, and traded for a
	 * session cookie. No /auth/me probe first.
	 */
	let brand = $state<BrandingState | null>(null);
	$effect(() => branding.subscribe((b) => (brand = b)));

	let phase = $state<'working' | 'expired' | 'error'>('working');
	let errorText = $state('');

	onMount(async () => {
		const raw = window.location.hash.replace(/^#/, '');
		// Wipe the token before anything else can read or record it. Native
		// call on purpose: SvelteKit's replaceState is not ready this early;
		// keeping history.state preserves the router's own entry data.
		history.replaceState(history.state, '', window.location.pathname + window.location.search);
		let token = '';
		try {
			token = decodeURIComponent(raw).trim();
		} catch {
			token = '';
		}
		if (!token) {
			phase = 'expired';
			return;
		}
		try {
			await webmailApi.sso(token);
			await goto('/webmail', { replaceState: true });
		} catch (err) {
			if (err instanceof WebmailApiError && (err.status === 401 || err.status === 403 || err.code === 'sso_invalid')) {
				phase = 'expired';
			} else {
				phase = 'error';
				errorText = err instanceof Error ? err.message : 'Webmail did not answer.';
			}
		}
	});
</script>

<svelte:head>
	<title>Opening webmail · {brand?.panel_name ?? 'Amira Solo'}</title>
</svelte:head>

<main class="flex min-h-svh items-center justify-center bg-muted/40 p-4">
	<div class="w-full max-w-sm">
		{#if phase === 'working'}
			<div class="flex flex-col items-center gap-3 text-center" role="status" aria-live="polite" data-testid="wm-sso-working">
				<Loader2 class="h-7 w-7 animate-spin text-primary" aria-hidden="true" />
				<p class="text-sm text-muted-foreground">Signing you in to webmail…</p>
			</div>
		{:else}
			<Card.Root class="shadow-lg" data-testid="wm-sso-failed">
				<Card.Header class="items-center text-center">
					<div class="mx-auto mb-2 flex h-12 w-12 items-center justify-center rounded-xl bg-muted">
						{#if phase === 'expired'}<Link2Off class="h-6 w-6 text-muted-foreground" />{:else}<Mail class="h-6 w-6 text-muted-foreground" />{/if}
					</div>
					<Card.Title class="text-lg" role="alert">
						{phase === 'expired' ? 'This login link has expired or was already used' : 'Could not open webmail'}
					</Card.Title>
					<Card.Description>
						{#if phase === 'expired'}
							Links from the panel work once, for one minute. Open webmail from the panel again, or sign in with the mailbox password.
						{:else}
							{errorText}
						{/if}
					</Card.Description>
				</Card.Header>
				<Card.Footer class="justify-center">
					<Button href="/webmail/login" data-testid="wm-sso-login">Go to the sign-in page</Button>
				</Card.Footer>
			</Card.Root>
		{/if}
	</div>
</main>
