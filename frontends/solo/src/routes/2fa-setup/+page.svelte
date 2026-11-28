<script lang="ts">
	/**
	 * Two-factor setup outside the app shell. Settings → Security → "Enforce
	 * 2FA" sends an account without it here (from the (app) layout and from
	 * any API call answered with `2fa_setup_required`); the panel stays closed
	 * until it is done, then the user continues to `?redirect=`. Lost the
	 * phone later? `amira-solo reset-2fa` on the server.
	 */
	import { goto } from '$app/navigation';
	import { safeRedirect } from '$lib/utils/safe-redirect';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import { get } from 'svelte/store';
	import { auth } from '$lib/stores/auth';
	import { branding, type BrandingState } from '$lib/stores/branding';
	import { api } from '$lib/api/client';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import * as Card from '$lib/components/ui/card';
	import * as Alert from '$lib/components/ui/alert';
	import { AlertCircle, Loader2, LogOut, ShieldCheck } from '@lucide/svelte';
	import ThemeToggle from '$lib/components/common/theme-toggle.svelte';

	let loading = $state(true);
	let required = $state(false);
	let email = $state('');
	let setupData = $state<{ secret: string; qr_uri: string } | null>(null);
	/** QR rendered in this browser from the otpauth:// URI (the secret never leaves it). */
	let qrDataUrl = $state<string | null>(null);
	let qrError = $state(false);
	$effect(() => {
		const uri = setupData?.qr_uri;
		qrError = false;
		if (!uri) {
			qrDataUrl = null;
			return;
		}
		let cancelled = false;
		(async () => {
			try {
				const { default: QRCode } = await import('qrcode');
				const url = await QRCode.toDataURL(uri, { width: 256, margin: 1, errorCorrectionLevel: 'M' });
				if (!cancelled) qrDataUrl = url;
			} catch {
				if (!cancelled) {
					qrDataUrl = null;
					qrError = true;
				}
			}
		})();
		return () => {
			cancelled = true;
		};
	});
	let code = $state('');
	/** The current password: a first 2FA setup needs it (the session alone is not enough). */
	let password = $state('');
	let busy = $state(false);
	let error = $state('');

	let brandingState = $state<BrandingState | null>(null);
	$effect(() => branding.subscribe((s) => (brandingState = s)));

	/** Where to continue afterwards: `?redirect=` (same-origin paths only) or the dashboard. */
	function target(): string {
		// Same-origin paths only (`/\evil.example` is another site to a browser).
		return safeRedirect(page.url.searchParams.get('redirect'), ['/login', '/2fa-setup']);
	}

	onMount(async () => {
		branding.load();
		if (!(await auth.checkAuth())) {
			goto(`/login?redirect=${encodeURIComponent(page.url.pathname + page.url.search)}`);
			return;
		}
		const user = get(auth).user;
		if (user?.totp_enabled) {
			goto(target());
			return;
		}
		required = !!user?.two_factor_setup_required;
		email = user?.email ?? '';
		loading = false;
	});

	async function start() {
		error = '';
		busy = true;
		try {
			setupData = await api.post<{ secret: string; qr_uri: string }>('/auth/totp/setup', {
				current_password: password
			});
			password = '';
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to start 2FA setup';
		} finally {
			busy = false;
		}
	}

	async function verify(e: SubmitEvent) {
		e.preventDefault();
		if (code.length !== 6) return;
		error = '';
		busy = true;
		try {
			await api.post('/auth/totp/verify', { code });
			// Refresh the profile so the app no longer sends us back here.
			await auth.checkAuth();
			goto(target());
		} catch (err) {
			error = err instanceof Error ? err.message : 'Invalid code';
			busy = false;
		}
	}
</script>

<svelte:head>
	<title>Set up two-factor authentication - {brandingState?.panel_name || 'Amira Solo'}</title>
</svelte:head>

<div class="relative flex min-h-svh items-center justify-center bg-background p-4">
	<div class="absolute right-4 top-4">
		<ThemeToggle />
	</div>
	<div class="w-full max-w-md">
		<Card.Root class="border-border/50 shadow-xl">
			<Card.Header class="space-y-1 pb-4">
				<Card.Title class="flex items-center gap-2 text-xl">
					<ShieldCheck class="h-5 w-5 shrink-0 text-primary" />
					Set up two-factor authentication
				</Card.Title>
				<Card.Description>
					{#if required}
						This server requires two-factor sign-in. Set it up to continue — it takes a minute with
						an authenticator app (Google Authenticator, Authy, 1Password…).
					{:else}
						Protect your account with a code from an authenticator app on every sign-in.
					{/if}
				</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-4">
				{#if error}
					<Alert.Root variant="destructive">
						<AlertCircle class="h-4 w-4" />
						<Alert.Title>Error</Alert.Title>
						<Alert.Description>{error}</Alert.Description>
					</Alert.Root>
				{/if}

				{#if loading}
					<div class="flex justify-center py-8">
						<Loader2 class="h-6 w-6 animate-spin text-muted-foreground" />
					</div>
				{:else if !setupData}
					{#if email}
						<p class="break-words text-sm text-muted-foreground">
							Signed in as <span class="font-medium text-foreground">{email}</span>
						</p>
					{/if}
					<div class="space-y-2">
						<Label for="setup-password">Your password</Label>
						<Input
							id="setup-password"
							type="password"
							bind:value={password}
							autocomplete="current-password"
						/>
					</div>
					<Button class="w-full" onclick={start} disabled={busy || !password}>
						{busy ? 'Starting...' : 'Set up 2FA'}
					</Button>
				{:else}
					<p class="text-sm">1. Scan this QR code with your authenticator app:</p>
					<div class="flex min-h-56 items-center justify-center rounded-lg bg-white p-4">
						{#if qrDataUrl}
							<img src={qrDataUrl} alt="TOTP QR code" class="h-48 w-48" />
						{:else if qrError}
							<p class="text-center text-sm text-neutral-700">
								Could not render the QR code — enter the secret below manually.
							</p>
						{:else}
							<Loader2 class="h-6 w-6 animate-spin text-neutral-500" />
						{/if}
					</div>
					<p class="break-all text-xs text-muted-foreground">
						Or enter this secret manually: <code class="rounded bg-muted px-1 py-0.5"
							>{setupData.secret}</code
						>
					</p>
					<form onsubmit={verify} class="space-y-2">
						<Label for="totp-code">2. Enter the 6-digit code it shows</Label>
						<Input
							id="totp-code"
							bind:value={code}
							placeholder="000000"
							maxlength={6}
							inputmode="numeric"
							autocomplete="one-time-code"
							class="text-center font-mono text-lg tracking-widest"
						/>
						<Button type="submit" class="w-full" disabled={busy || code.length !== 6}>
							{busy ? 'Verifying...' : 'Verify & Enable'}
						</Button>
					</form>
				{/if}
			</Card.Content>
			<Card.Footer class="flex-wrap justify-between gap-2">
				{#if required}
					<span class="text-xs text-muted-foreground"
						>The rest of the panel opens once 2FA is on.</span
					>
				{:else}
					<Button variant="ghost" size="sm" href={target()}>Not now</Button>
				{/if}
				<Button variant="ghost" size="sm" onclick={() => auth.logout()}>
					<LogOut class="mr-1 h-4 w-4" />
					Sign out
				</Button>
			</Card.Footer>
		</Card.Root>
	</div>
</div>
