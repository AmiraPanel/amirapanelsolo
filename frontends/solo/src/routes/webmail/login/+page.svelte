<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { AlertCircle, Eye, EyeOff, Loader2, Lock, Mail } from '@lucide/svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import * as Card from '$lib/components/ui/card';
	import * as Alert from '$lib/components/ui/alert';
	import ThemeToggle from '$lib/components/common/theme-toggle.svelte';
	import { branding, sanitizeCssUrl, type BrandingState } from '$lib/stores/branding';
	import { formatRetry, webmailApi, WebmailApiError } from '$lib/api/webmail';

	let brand = $state<BrandingState | null>(null);
	$effect(() => branding.subscribe((b) => (brand = b)));

	let email = $state(page.url.searchParams.get('email') ?? '');
	let password = $state('');
	let showPassword = $state(false);
	let loading = $state(false);
	let error = $state('');
	/** 0 = normal, 1 = after 2 s, 2 = after 8 s of waiting for the sign-in answer. */
	let slow = $state<0 | 1 | 2>(0);
	let passwordEl = $state<HTMLInputElement | null>(null);
	/**
	 * The previous attempt in this page session was a wrong password. Dovecot
	 * then delays checks from this IP, so a slow answer or a `busy` 503 on the
	 * next try means "throttled", not "server overloaded".
	 */
	let lastWasWrongPassword = false;
	let emailEl = $state<HTMLInputElement | null>(null);

	let panelName = $derived(brand?.panel_name ?? 'Amira Solo');
	let reason = $derived(page.url.searchParams.get('reason'));

	/** Same-origin `/webmail…` paths only. */
	function target(): string {
		const raw = page.url.searchParams.get('redirect') ?? '';
		return raw.startsWith('/webmail') && !raw.startsWith('/webmail/login') && !raw.startsWith('//') ? raw : '/webmail';
	}

	// No `/auth/me` probe here: the session cookie is HttpOnly, so the only way
	// to ask would be a request that answers 401 (and logs it) on every visit.
	// The mail layout sends signed-in users on; a second sign-in is harmless.
	onMount(async () => {
		await tick();
		(email ? passwordEl : emailEl)?.focus();
	});

	const THROTTLED_MESSAGE = 'Too many attempts from your network — wait a minute and try again.';

	function isWrongPassword(err: unknown): boolean {
		return err instanceof WebmailApiError && (err.status === 401 || err.code === 'invalid_credentials');
	}

	/** Busy / slow server failure right after a wrong password = auth delay for this IP. */
	function looksThrottled(err: unknown, elapsedMs: number): boolean {
		if (!lastWasWrongPassword || !(err instanceof WebmailApiError)) return false;
		if (err.code === 'busy') return true;
		return elapsedMs >= 8000 && (err.status === 0 || err.status >= 500);
	}

	function loginError(err: unknown): string {
		if (!(err instanceof WebmailApiError)) return 'Sign-in failed. Please try again.';
		const wait = err.retryAfter ? formatRetry(err.retryAfter) : null;
		switch (err.status) {
			case 429:
				if (err.code === 'locked')
					return `Too many failed sign-ins for this mailbox. For your security it is locked for ${wait ?? 'a few minutes'}. Try again later.`;
				return `Too many sign-in attempts from your network. Try again in ${wait ?? 'a minute'}.`;
			case 401:
			case 403:
				return err.message && err.message !== 'Unauthorized' ? err.message : 'Wrong email address or password.';
			case 502:
			case 503:
			case 504:
				if (err.code === 'busy')
					return `The mail server is busy right now. Try again in ${wait ?? 'a moment'}.`;
				return `The mail server is not reachable right now${wait ? `. Try again in ${wait}` : '. Please try again in a few minutes'}.`;
			case 0:
				return 'Cannot reach the server. Check your internet connection and try again.';
			default:
				return err.message || 'Sign-in failed. Please try again.';
		}
	}

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		if (loading) return;
		error = '';
		loading = true;
		slow = 0;
		const t1 = setTimeout(() => (slow = 1), 2000);
		const t2 = setTimeout(() => (slow = 2), 8000);
		const started = Date.now();
		try {
			await webmailApi.login(email.trim(), password);
			password = '';
			await goto(target(), { replaceState: true });
		} catch (err) {
			if (looksThrottled(err, Date.now() - started)) {
				error = THROTTLED_MESSAGE;
				// Still throttled: the next busy answer means the same thing.
			} else {
				error = loginError(err);
				lastWasWrongPassword = isWrongPassword(err);
			}
			loading = false;
			await tick();
			passwordEl?.select();
		} finally {
			clearTimeout(t1);
			clearTimeout(t2);
			slow = 0;
		}
	}
</script>

<svelte:head>
	<title>Sign in · Webmail · {panelName}</title>
</svelte:head>

<main
	class="relative flex min-h-svh items-center justify-center bg-muted/40 p-4"
	style={sanitizeCssUrl(brand?.login_background_url)
		? `background-image: url('${sanitizeCssUrl(brand?.login_background_url)}'); background-size: cover; background-position: center;`
		: ''}
>
	<div class="absolute right-4 top-4">
		<ThemeToggle />
	</div>

	<div class="w-full max-w-sm">
		<div class="mb-6 flex flex-col items-center text-center">
			{#if brand?.logo_url}
				<img src={brand.logo_url} alt="" class="mb-3 h-12 w-auto" />
			{:else}
				<div class="mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-primary/10">
					<Mail class="h-6 w-6 text-primary" aria-hidden="true" />
				</div>
			{/if}
			<h1 class="text-2xl font-semibold tracking-tight">Webmail</h1>
			<p class="mt-1 text-sm text-muted-foreground">{panelName}</p>
		</div>

		<Card.Root class="border-border/60 shadow-lg">
			<Card.Header class="pb-3">
				<Card.Title class="text-lg">Sign in to your mailbox</Card.Title>
				<Card.Description>Use your full email address and mailbox password.</Card.Description>
			</Card.Header>
			<Card.Content>
				{#if reason === 'logged_out' && !error}
					<Alert.Root class="mb-4">
						<Lock class="h-4 w-4" />
						<Alert.Description>You have been signed out.</Alert.Description>
					</Alert.Root>
				{:else if reason === 'password_changed' && !error}
					<Alert.Root class="mb-4">
						<Lock class="h-4 w-4" />
						<Alert.Description>Your password was changed. Sign in with the new password.</Alert.Description>
					</Alert.Root>
				{/if}
				{#if error}
					<Alert.Root variant="destructive" class="mb-4" aria-live="assertive">
						<AlertCircle class="h-4 w-4" />
						<Alert.Description>{error}</Alert.Description>
					</Alert.Root>
				{/if}

				<form class="space-y-4" onsubmit={submit} aria-busy={loading}>
					<div class="space-y-2">
						<Label for="wm-email">Email address</Label>
						<Input
							id="wm-email"
							type="email"
							bind:ref={emailEl}
							bind:value={email}
							autocomplete="username"
							placeholder="you@example.com"
							required
						/>
					</div>
					<div class="space-y-2">
						<Label for="wm-password">Password</Label>
						<div class="relative">
							<Input
								id="wm-password"
								type={showPassword ? 'text' : 'password'}
								bind:ref={passwordEl}
								bind:value={password}
								autocomplete="current-password"
								required
								class="pr-10"
							/>
							<button
								type="button"
								class="absolute inset-y-0 right-0 flex w-10 items-center justify-center text-muted-foreground hover:text-foreground"
								onclick={() => (showPassword = !showPassword)}
								aria-label={showPassword ? 'Hide password' : 'Show password'}
								aria-pressed={showPassword}
							>
								{#if showPassword}<EyeOff class="h-4 w-4" />{:else}<Eye class="h-4 w-4" />{/if}
							</button>
						</div>
					</div>
					<Button type="submit" class="w-full" disabled={loading || !email || !password}>
						{#if loading}
							<Loader2 class="mr-2 h-4 w-4 animate-spin" />
							Signing in…
						{:else}
							Sign in
						{/if}
					</Button>
					<p class="-mt-2 min-h-4 text-center text-xs text-muted-foreground" aria-live="polite" data-testid="wm-login-progress">
						{#if loading && slow === 1}
							Checking your password…
						{:else if loading && slow === 2}
							Still checking… this can take a moment after several wrong attempts.
						{/if}
					</p>
				</form>
			</Card.Content>
		</Card.Root>

		<p class="mt-4 text-center text-xs text-muted-foreground">
			Forgot your password? Ask the person who manages your email account.
		</p>
		{#if brand?.footer_text}
			<p class="mt-2 text-center text-xs text-muted-foreground">{brand.footer_text}</p>
		{/if}
	</div>
</main>
