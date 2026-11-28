<script lang="ts">
	import { pageTitle } from '$lib/utils/title';
	import { goto } from '$app/navigation';
	import { safeRedirect } from '$lib/utils/safe-redirect';
	import { page } from '$app/state';
	import { auth } from '$lib/stores/auth';
	import { branding, sanitizeCssColor, sanitizeCssUrl, type BrandingState } from '$lib/stores/branding';
	import { api } from '$lib/api/client';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import * as Card from '$lib/components/ui/card';
	import * as Alert from '$lib/components/ui/alert';
	import { Shield, Server, AlertCircle, KeyRound, Rocket, Clock } from '@lucide/svelte';
	import ThemeToggle from '$lib/components/common/theme-toggle.svelte';
	import { onMount } from 'svelte';
	import { passkeysSupported, passkeyErrorMessage } from '$lib/passkeys';
	import BotCheck from '$lib/components/common/bot-check.svelte';
	import { loadLoginOptions } from '$lib/bot-check';

	const DEMO = import.meta.env.VITE_DEMO === '1';

	let login = $state('');
	let password = $state('');
	let totpCode = $state('');
	let error = $state('');
	let loading = $state(false);
	let showTotp = $state(false);
	let passkeysAvailable = $state(false);
	// Set when this address has failed too often and must pass the bot check.
	let botCheckSiteKey = $state<string | null>(null);

	async function refreshBotCheck() {
		const options = await loadLoginOptions();
		botCheckSiteKey = options.bot_check_required ? options.turnstile_site_key : null;
	}
	let setupPending = $state(false);

	let brandingState = $state<BrandingState | null>(null);

	// Sent here by the idle timeout (Settings → Security).
	let signedOutIdle = $derived(page.url.searchParams.get('reason') === 'idle');

	/** Where to go after the session is established: the page the user asked
	 * for (`?redirect=/path`, same-origin paths only) or the dashboard. */
	function postLoginTarget(): string {
		if (setupPending) return '/setup';
		return safeRedirect(page.url.searchParams.get('redirect'), ['/login']);
	}

	$effect(() => {
		const unsub = branding.subscribe((state) => {
			brandingState = state;
		});
		return unsub;
	});

	onMount(async () => {
		// Check if first-run setup is needed
		try {
			const res = await fetch('/api/v1/setup/status');
			if (res.ok) {
				const data = await res.json();
				if (!data.completed) {
					setupPending = true;
				}
			}
		} catch {
			// Ignore — continue to login if setup endpoint unavailable
		}

		if (await api.restoreSession()) {
			goto(postLoginTarget());
			return;
		}
		branding.load();
		passkeysAvailable = passkeysSupported();
		refreshBotCheck();
	});

	async function handleLogin(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		loading = true;

		try {
			const result = await auth.login(login, password, showTotp ? totpCode : undefined);

			if (result.requires_totp) {
				showTotp = true;
				loading = false;
				return;
			}

			goto(postLoginTarget());
		} catch (err) {
			error = err instanceof Error ? err.message : 'Login failed. Please try again.';
			loading = false;
			// A failed try may have brought this address to the bot check.
			if (!botCheckSiteKey) refreshBotCheck();
		}
	}

	/** Demo build: one click signs in. */
	async function demoLogin() {
		error = '';
		loading = true;
		try {
			await auth.login('admin@example.com', 'demo');
			goto('/');
		} catch (err) {
			error = err instanceof Error ? err.message : 'Login failed.';
			loading = false;
		}
	}

	async function handlePasskeyLogin() {
		error = '';
		loading = true;
		try {
			await auth.loginWithPasskey();
			goto(postLoginTarget());
		} catch (err) {
			error = passkeyErrorMessage(err);
			loading = false;
		}
	}

	function handleBackToLogin() {
		showTotp = false;
		totpCode = '';
		error = '';
	}
</script>

<svelte:head>
	<title>{pageTitle('Login', brandingState?.panel_name)}</title>
	{#if sanitizeCssColor(brandingState?.primary_color)}
		{@html `<style>:root { --primary: ${sanitizeCssColor(brandingState?.primary_color)}; }</style>`}
	{/if}
</svelte:head>

<div
	class="relative flex min-h-svh items-center justify-center bg-background p-4"
	style={sanitizeCssUrl(brandingState?.login_background_url) ? `background-image: url('${sanitizeCssUrl(brandingState?.login_background_url)}'); background-size: cover; background-position: center;` : ''}
>
	<div class="absolute right-4 top-4">
		<ThemeToggle />
	</div>
	<div class="w-full max-w-md">
		<!-- Logo / Branding -->
		<div class="mb-8 text-center">
			{#if brandingState?.logo_url}
				<img
					src={brandingState.logo_url}
					alt={brandingState.panel_name}
					class="mx-auto mb-4 h-16 w-auto"
				/>
			{:else}
				<div
					class="mx-auto mb-4 flex h-16 w-16 items-center justify-center rounded-xl bg-primary/10"
				>
					<Server class="h-8 w-8 text-primary" />
				</div>
			{/if}
			<h1 class="text-3xl font-bold tracking-tight text-foreground">{brandingState?.panel_name ?? 'Amira Solo'}</h1>
			<p class="mt-2 text-sm text-muted-foreground">{brandingState?.panel_description ?? 'Web Hosting Control Panel'}</p>
		</div>

		{#if DEMO}
			<Card.Root class="border-primary/40 shadow-xl">
				<Card.Header class="pb-2">
					<Card.Title class="text-lg">Try the demo</Card.Title>
					<Card.Description>
						A developer's VPS with sites, apps, databases and email. Everything runs in your
						browser with sample data, so click anything.
					</Card.Description>
				</Card.Header>
				<Card.Content>
					{#if error}
						<Alert.Root variant="destructive" class="mb-4">
							<AlertCircle class="h-4 w-4" />
							<Alert.Title>Error</Alert.Title>
							<Alert.Description>{error}</Alert.Description>
						</Alert.Root>
					{/if}
					<Button class="w-full" disabled={loading} onclick={demoLogin}>
						{loading ? 'Opening...' : 'Open the demo'}
					</Button>
				</Card.Content>
			</Card.Root>
		{:else}
			<!-- Login Card -->
			<Card.Root class="border-border/50 shadow-xl">
				<Card.Header class="space-y-1 pb-4">
					<Card.Title class="text-xl">
						{#if showTotp}
							Two-Factor Authentication
						{:else}
							Sign in to your account
						{/if}
					</Card.Title>
					<Card.Description>
						{#if showTotp}
							Enter the 6-digit code from your authenticator app
						{:else}
							Enter your credentials to access the panel
						{/if}
					</Card.Description>
				</Card.Header>
				<Card.Content>
					{#if signedOutIdle && !error && !showTotp}
						<Alert.Root class="mb-4">
							<Clock class="h-4 w-4" />
							<Alert.Title>Signed out after inactivity</Alert.Title>
							<Alert.Description>
								Your session was idle for longer than this server allows. Sign in again to continue.
							</Alert.Description>
						</Alert.Root>
					{/if}
					{#if error}
						<Alert.Root variant="destructive" class="mb-4">
							<AlertCircle class="h-4 w-4" />
							<Alert.Title>Error</Alert.Title>
							<Alert.Description>{error}</Alert.Description>
						</Alert.Root>
					{/if}

					<form onsubmit={handleLogin} class="space-y-4">
						{#if botCheckSiteKey}
							<BotCheck siteKey={botCheckSiteKey} />
						{/if}
						{#if showTotp}
							<!-- TOTP Step -->
							<div class="space-y-2">
								<Label for="totp">Authentication Code</Label>
								<div class="flex items-center gap-2">
									<Shield class="h-4 w-4 text-muted-foreground" />
									<Input
										id="totp"
										type="text"
										placeholder="000000"
										bind:value={totpCode}
										maxlength={6}
										autocomplete="one-time-code"
										class="font-mono text-center text-lg tracking-widest"
										required
									/>
								</div>
							</div>

							<div class="flex gap-2">
								<Button
									type="button"
									variant="outline"
									class="flex-1"
									onclick={handleBackToLogin}
								>
									Back
								</Button>
								<Button type="submit" class="flex-1" disabled={loading || totpCode.length !== 6}>
									{#if loading}
										Verifying...
									{:else}
										Verify
									{/if}
								</Button>
							</div>
						{:else}
							<!-- Setup pending notice -->
							{#if setupPending}
								<Alert.Root class="mb-4">
									<Rocket class="h-4 w-4" />
									<Alert.Title>Welcome!</Alert.Title>
									<Alert.Description>
										Log in with your admin credentials to start the setup wizard.
									</Alert.Description>
								</Alert.Root>
							{/if}

							<!-- Login Step -->
							<div class="space-y-2">
								<Label for="login">Username or Email</Label>
								<Input
									id="login"
									type="text"
									placeholder="admin"
									bind:value={login}
									autocomplete="username"
									required
								/>
							</div>

							<div class="space-y-2">
								<Label for="password">Password</Label>
								<Input
									id="password"
									type="password"
									placeholder="Enter your password"
									bind:value={password}
									autocomplete="current-password"
									required
								/>
							</div>

							<Button type="submit" class="w-full" disabled={loading}>
								{#if loading}
									Signing in...
								{:else}
									Sign In
								{/if}
							</Button>

							{#if passkeysAvailable}
								<Button
									type="button"
									variant="outline"
									class="w-full"
									disabled={loading}
									onclick={handlePasskeyLogin}
								>
									<KeyRound class="mr-2 h-4 w-4" />
									Sign in with a passkey
								</Button>
							{/if}
						{/if}
					</form>
				</Card.Content>
			</Card.Root>
		{/if}

		<!-- Footer -->
		<p class="mt-6 text-center text-xs text-muted-foreground">
			{brandingState?.footer_text ?? (brandingState?.panel_name ?? 'Amira Solo')}
		</p>
	</div>
</div>
