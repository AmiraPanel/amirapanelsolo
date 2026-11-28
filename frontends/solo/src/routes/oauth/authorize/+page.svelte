<script lang="ts">
	import { page } from '$app/state';
	import { api } from '$lib/api/client';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import * as Card from '$lib/components/ui/card';
	import * as Alert from '$lib/components/ui/alert';
	import { Badge } from '$lib/components/ui/badge';
	import { Shield, Server, AlertCircle, CheckCircle, XCircle, Loader2 } from '@lucide/svelte';
	import ThemeToggle from '$lib/components/common/theme-toggle.svelte';
	import { onMount } from 'svelte';

	// OAuth params from query string
	let clientId = $derived(page.url.searchParams.get('client_id') ?? '');
	let redirectUri = $derived(page.url.searchParams.get('redirect_uri') ?? '');
	let oauthState = $derived(page.url.searchParams.get('state') ?? '');
	let scope = $derived(page.url.searchParams.get('scope') ?? 'mcp');
	let codeChallenge = $derived(page.url.searchParams.get('code_challenge') ?? '');
	let codeChallengeMethod = $derived(page.url.searchParams.get('code_challenge_method') ?? 'S256');
	let resource = $derived(page.url.searchParams.get('resource') ?? '');

	// Auth state
	let isLoggedIn = $state(false);
	let clientName = $state('');
	let redirectHost = $state('');
	// False until /oauth/client confirms the redirect URI was registered by the
	// client: until then neither Allow nor Deny sends the browser to it (Deny
	// would otherwise be an open redirect to any URL in the link).
	let redirectRegistered = $state(false);
	let accountEmail = $state('');
	let error = $state('');
	let loading = $state(false);
	let approving = $state(false);

	// Login form
	let email = $state('');
	let password = $state('');
	let totpCode = $state('');
	let showTotp = $state(false);

	onMount(async () => {
		// Check if user already has a valid session
		if (await api.restoreSession()) {
			try {
				const me = await api.get<{ email?: string }>('/auth/me');
				accountEmail = me?.email ?? '';
				isLoggedIn = true;
			} catch {
				// Token expired — need to re-login
				api.clearTokens();
			}
		}

	});

	// Who is asking and where the code goes. The name is self-declared at
	// registration, so the redirect host is shown alongside it.
	$effect(() => {
		if (!isLoggedIn || !clientId) return;
		api
			.get<{ client_name: string; redirect_host: string; redirect_uri_registered: boolean }>(
				`/oauth/client?client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}`
			)
			.then((c) => {
				clientName = c.client_name;
				redirectHost = c.redirect_host;
				redirectRegistered = c.redirect_uri_registered;
				if (!c.redirect_uri_registered) {
					error = `This request would send you to ${c.redirect_host}, which ${c.client_name} did not register. Do not continue.`;
				}
			})
			.catch(() => {
				clientName = 'Unknown application';
				redirectRegistered = false;
				error = 'This application is not registered with this panel.';
			});
	});

	async function handleLogin(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		loading = true;

		try {
			const result = await api.post<{
				access_token?: string;
				requires_totp: boolean;
			}>('/auth/login', { email, password, totp_code: showTotp ? totpCode : undefined });

			if (result.requires_totp && !showTotp) {
				showTotp = true;
				loading = false;
				return;
			}

			if (result.access_token) {
				api.setAccessToken(result.access_token);
				accountEmail = email;
				isLoggedIn = true;
			}
		} catch (err) {
			error = err instanceof Error ? err.message : 'Login failed';
		} finally {
			loading = false;
		}
	}

	async function handleApprove() {
		error = '';
		approving = true;

		try {
			// Backend returns JSON { redirect_url } — we navigate the browser manually.
			const data = await api.post<{ redirect_url: string }>('/oauth/approve', {
				client_id: clientId,
				redirect_uri: redirectUri,
				code_challenge: codeChallenge,
				code_challenge_method: codeChallengeMethod,
				state: oauthState || undefined,
				scope: scope,
				resource: resource || undefined
			});

			if (data.redirect_url) {
				window.location.href = data.redirect_url;
				return;
			}

			error = 'Unexpected response from server';
		} catch (err) {
			error = err instanceof Error ? err.message : 'Authorization failed';
		} finally {
			approving = false;
		}
	}

	function isValidRedirectUri(uri: string): boolean {
		return (
			uri.startsWith('https://') ||
			uri.startsWith('http://localhost') ||
			uri.startsWith('http://127.0.0.1') ||
			uri.startsWith('http://[::1]')
		);
	}

	function handleDeny() {
		if (!redirectRegistered) {
			// Not confirmed as the client's own address: just leave.
			window.location.href = '/';
			return;
		}
		if (!isValidRedirectUri(redirectUri)) {
			error = 'Invalid redirect URI — cannot redirect.';
			return;
		}
		const sep = redirectUri.includes('?') ? '&' : '?';
		const url = `${redirectUri}${sep}error=access_denied&error_description=User+denied+the+request${oauthState ? `&state=${encodeURIComponent(oauthState)}` : ''}`;
		window.location.href = url;
	}

	const scopeDescriptions: Record<string, string> = {
		mcp: 'Access MCP tools \u2014 deploy sites, manage domains, manage WordPress'
	};
</script>

<svelte:head>
	<title>Authorize Application - Amira Solo</title>
</svelte:head>

<div class="relative flex min-h-svh items-center justify-center bg-background p-4">
	<div class="absolute right-4 top-4">
		<ThemeToggle />
	</div>
	<div class="w-full max-w-md">
		<!-- Logo -->
		<div class="mb-8 text-center">
			<div class="mx-auto mb-4 flex h-16 w-16 items-center justify-center rounded-xl bg-primary/10">
				<Server class="h-8 w-8 text-primary" />
			</div>
			<h1 class="text-2xl font-bold tracking-tight text-foreground">Amira Solo</h1>
			<p class="mt-1 text-sm text-muted-foreground">OAuth Authorization</p>
		</div>

		{#if !clientId || !redirectUri || !codeChallenge}
			<!-- Missing params error -->
			<Card.Root class="border-destructive/50 shadow-xl">
				<Card.Content>
					<Alert.Root variant="destructive">
						<AlertCircle class="h-4 w-4" />
						<Alert.Title>Invalid Request</Alert.Title>
						<Alert.Description>
							Missing required OAuth parameters. This page should be reached via an OAuth authorization flow.
						</Alert.Description>
					</Alert.Root>
				</Card.Content>
			</Card.Root>
		{:else if !isLoggedIn}
			<!-- Login form -->
			<Card.Root class="border-border/50 shadow-xl">
				<Card.Header class="space-y-1 pb-4">
					<Card.Title class="text-xl">
						{#if showTotp}
							Two-Factor Authentication
						{:else}
							Sign in to continue
						{/if}
					</Card.Title>
					<Card.Description>
						{#if showTotp}
							Enter the 6-digit code from your authenticator app
						{:else}
							An application wants to connect to your Amira Solo account
						{/if}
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

					<form onsubmit={handleLogin} class="space-y-4">
						{#if showTotp}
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
								<Button type="button" variant="outline" class="flex-1" onclick={() => { showTotp = false; totpCode = ''; error = ''; }}>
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
							<div class="space-y-2">
								<Label for="email">Email</Label>
								<Input id="email" type="email" placeholder="admin@example.com" bind:value={email} autocomplete="email" required />
							</div>
							<div class="space-y-2">
								<Label for="password">Password</Label>
								<Input id="password" type="password" placeholder="Enter your password" bind:value={password} autocomplete="current-password" required />
							</div>
							<Button type="submit" class="w-full" disabled={loading}>
								{#if loading}
									Signing in...
								{:else}
									Sign In
								{/if}
							</Button>
						{/if}
					</form>
				</Card.Content>
			</Card.Root>
		{:else}
			<!-- Consent card -->
			<Card.Root class="border-border/50 shadow-xl">
				<Card.Header class="space-y-2 pb-4">
					<Card.Title class="text-xl">Authorize Application</Card.Title>
					<Card.Description>
						<span class="font-medium text-foreground">{clientName || '…'}</span> wants to access your Amira Solo account{#if accountEmail}{' '}<span class="font-medium text-foreground">{accountEmail}</span>{/if}
					</Card.Description>
					{#if redirectHost}
						<p class="text-xs text-muted-foreground">
							After you allow, you will be sent to <span class="font-medium text-foreground">{redirectHost}</span>
						</p>
					{/if}
				</Card.Header>
				<Card.Content class="space-y-4">
					{#if error}
						<Alert.Root variant="destructive">
							<AlertCircle class="h-4 w-4" />
							<Alert.Title>Error</Alert.Title>
							<Alert.Description>{error}</Alert.Description>
						</Alert.Root>
					{/if}

					<!-- Requested permissions -->
					<div class="rounded-lg border p-4 space-y-3">
						<p class="text-sm font-medium">This application will be able to:</p>
						{#each scope.split(' ') as s}
							<div class="flex items-start gap-2">
								<CheckCircle class="mt-0.5 h-4 w-4 shrink-0 text-green-600 dark:text-green-400" />
								<div>
									<Badge variant="secondary" class="mb-1">{s}</Badge>
									<p class="text-sm text-muted-foreground">{scopeDescriptions[s] ?? s}</p>
								</div>
							</div>
						{/each}
					</div>

					<!-- Security notice -->
					<p class="text-xs text-muted-foreground">
						By clicking Allow, you authorize this application to access your account with the permissions listed above. You can revoke access at any time from your account settings.
					</p>

					<!-- Action buttons -->
					<div class="flex gap-3 pt-2">
						<Button variant="outline" class="flex-1" onclick={handleDeny} disabled={approving}>
							<XCircle class="mr-2 h-4 w-4" />
							Deny
						</Button>
						<Button class="flex-1" onclick={handleApprove} disabled={approving || !redirectRegistered}>
							{#if approving}
								<Loader2 class="mr-2 h-4 w-4 animate-spin" />
								Authorizing...
							{:else}
								<CheckCircle class="mr-2 h-4 w-4" />
								Allow
							{/if}
						</Button>
					</div>
				</Card.Content>
			</Card.Root>
		{/if}

		<p class="mt-6 text-center text-xs text-muted-foreground">
			Amira Solo &mdash; AmiraTech
		</p>
	</div>
</div>
