<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { toast } from 'svelte-sonner';
	import { setupApi } from '$lib/api/setup';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Switch } from '$lib/components/ui/switch';
	import * as Card from '$lib/components/ui/card';
	import * as Alert from '$lib/components/ui/alert';
	import { Separator } from '$lib/components/ui/separator';
	import {
		Rocket,
		Globe,
		Cloud,
		Network,
		CheckCircle,
		ArrowRight,
		ArrowLeft,
		SkipForward,
		AlertCircle,
		Loader2,
		Plug,
		Copy,
		Check,
		Key,
		Circle,
		ExternalLink
	} from '@lucide/svelte';

	// ── Step Definitions ────────────────────────────────────────────────
	const STEPS = [
		{ label: 'Welcome', icon: Rocket },
		{ label: 'Hostname', icon: Globe },
		{ label: 'DNS Provider', icon: Cloud },
		{ label: 'DNS Config', icon: Network },
		{ label: 'MCP', icon: Plug },
		{ label: 'Finalizing', icon: Loader2 },
		{ label: 'Complete', icon: CheckCircle }
	] as const;

	const TOTAL_STEPS = STEPS.length;

	// ── State ───────────────────────────────────────────────────────────
	let currentStep = $state(0);
	let loading = $state(false);
	let error = $state('');

	// Track which steps were completed (not skipped)
	let completedSteps = $state<number[]>([]);

	// Step 1: Hostname + Email
	let hostname = $state('');
	let adminEmail = $state('');

	// Step 2: DNS Provider
	let dnsProvider = $state<'self_managed' | 'cloudflare'>('self_managed');

	// Step 3: Nameservers (self-managed) or Cloudflare token
	let ns1 = $state('');
	let ns2 = $state('');
	let nsAutoFilled = $state(false);
	let cfApiToken = $state('');
	let cfProxyDefault = $state(true);
	let cfAutoSetup = $state(true);

	// Step 4: MCP Connection
	let mcpApiKey = $state('');
	let mcpUrl = $state('');
	let mcpConnectorUrl = $state('');
	let mcpGenerated = $state(false);
	let mcpCopiedKey = $state(false);
	let mcpCopiedConfig = $state(false);

	// Step 5: Finalizing
	let finalizeStarted = $state(false);
	let finalizeTasks = $state<
		Array<{
			label: string;
			status: 'pending' | 'running' | 'done' | 'skipped' | 'error';
			message?: string;
		}>
	>([
		{ label: 'Syncing DNS records', status: 'pending' },
		{ label: 'Provisioning SSL certificate', status: 'pending' },
		{ label: 'Finalizing configuration', status: 'pending' }
	]);
	let finalizeComplete = $state(false);
	let panelUrl = $state('');
	let loginEmail = $state('');

	// Prefill what the panel already knows (an earlier run, the installer or
	// the admin account); the fields stay editable.
	onMount(async () => {
		try {
			const d = await setupApi.getDefaults();
			if (!hostname && d.hostname) hostname = d.hostname;
			if (!adminEmail && d.admin_email) adminEmail = d.admin_email;
		} catch {
			// Nothing to prefill.
		}
	});

	// ── Derived ─────────────────────────────────────────────────────────
	let progressPercent = $derived(Math.round((currentStep / (TOTAL_STEPS - 1)) * 100));

	// All finalize tasks have reached a terminal state (done/skipped/error)
	let allTasksFinished = $derived(
		finalizeTasks.every((t) => ['done', 'skipped', 'error'].includes(t.status))
	);

	// Auto-fill nameservers when hostname changes (only if auto-filled or empty)
	$effect(() => {
		if (hostname && ((!ns1 && !ns2) || nsAutoFilled)) {
			const baseDomain = hostname.replace(/^[^.]+\./, '');
			if (baseDomain && baseDomain.includes('.')) {
				ns1 = `ns1.${baseDomain}`;
				ns2 = `ns2.${baseDomain}`;
				nsAutoFilled = true;
			}
		}
	});

	// Auto-trigger finalization when entering step 5
	$effect(() => {
		if (currentStep === 5 && !finalizeStarted) {
			runFinalization();
		}
	});

	async function runFinalization() {
		if (finalizeStarted) return;
		finalizeStarted = true;

		// Task 1: Sync DNS
		finalizeTasks[0].status = 'running';
		finalizeTasks = [...finalizeTasks];
		try {
			const res = await setupApi.syncDns();
			const problems = res.errors ?? [];
			const notes = res.notes ?? [];
			finalizeTasks[0].status = 'done';
			let message = res.synced > 0 ? `${res.synced} records synced` : 'No sync needed';
			if (problems.length > 0) {
				message += `. Left unchanged at Cloudflare (${problems.length}): ${problems.join('; ')}`;
			}
			if (notes.length > 0) {
				message += `. Not written (${notes.length}) — they belong to the rest of your zone; add them by hand if this server should serve them: ${notes.join('; ')}`;
			}
			finalizeTasks[0].message = message;
		} catch (err) {
			finalizeTasks[0].status = 'error';
			finalizeTasks[0].message =
				err instanceof Error ? err.message : 'DNS sync failed';
		}
		finalizeTasks = [...finalizeTasks];

		// Task 2: Provision SSL (auto — uses admin email)
		finalizeTasks[1].status = 'running';
		finalizeTasks[1].message = 'This may take up to a minute...';
		finalizeTasks = [...finalizeTasks];
		try {
			const res = await setupApi.provisionSsl();
			finalizeTasks[1].status = res.ssl_issued ? 'done' : 'skipped';
			finalizeTasks[1].message =
				res.message || (res.ssl_issued ? 'Certificate issued' : 'Skipped');
		} catch (err) {
			// SSL failure is non-blocking — user can retry from Settings > Panel SSL
			finalizeTasks[1].status = 'skipped';
			finalizeTasks[1].message =
				'SSL provisioning failed — you can retry later from Settings > Panel SSL. ' +
				(err instanceof Error ? err.message : '');
		}
		finalizeTasks = [...finalizeTasks];

		// Task 3: Complete setup
		finalizeTasks[2].status = 'running';
		finalizeTasks = [...finalizeTasks];
		try {
			const res = await completeWithRetry();
			finalizeTasks[2].status = 'done';
			panelUrl = res.panel_url || '';
			loginEmail = res.login_email || '';
			finalizeComplete = true;
		} catch (err) {
			finalizeTasks[2].status = 'error';
			finalizeTasks[2].message =
				err instanceof Error ? err.message : 'Failed to finalize';
		}
		finalizeTasks = [...finalizeTasks];
	}

	// The SSL step reloads Nginx just before this call, which can silently drop
	// the next request on the browser's existing connection. Give each attempt
	// a deadline and try again; the endpoint is idempotent.
	async function completeWithRetry() {
		let lastError: unknown;
		for (let attempt = 0; attempt < 3; attempt++) {
			try {
				return await Promise.race([
					setupApi.complete(),
					new Promise<never>((_, reject) =>
						setTimeout(() => reject(new Error('The server did not answer in time')), 15000)
					)
				]);
			} catch (err) {
				lastError = err;
			}
		}
		throw lastError;
	}

	// ── Helpers ─────────────────────────────────────────────────────────
	function selectDnsProvider(provider: 'self_managed' | 'cloudflare') {
		dnsProvider = provider;
		if (provider === 'self_managed') {
			cfApiToken = '';
			cfProxyDefault = true;
			cfAutoSetup = true;
		}
	}

	// ── Step Handlers ───────────────────────────────────────────────────
	async function submitHostname(): Promise<boolean> {
		if (!hostname.trim()) {
			error = 'Please enter a hostname.';
			return false;
		}
		if (!adminEmail.trim() || !adminEmail.includes('@') || !adminEmail.includes('.')) {
			error = 'Please enter a valid email address for SSL registration.';
			return false;
		}
		try {
			await setupApi.stepHostname({
				hostname: hostname.trim(),
				admin_email: adminEmail.trim()
			});
			toast.success('Hostname and email configured successfully.');
			return true;
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to set hostname.';
			return false;
		}
	}

	async function submitDnsProvider(): Promise<boolean> {
		try {
			await setupApi.stepDnsProvider({ dns_provider: dnsProvider });
			toast.success(
				`DNS provider set to ${dnsProvider === 'cloudflare' ? 'Cloudflare' : 'Self-managed'}.`
			);
			return true;
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to set DNS provider.';
			return false;
		}
	}

	async function submitNameservers(): Promise<boolean> {
		if (!ns1.trim() || !ns2.trim()) {
			error = 'Please enter both nameservers.';
			return false;
		}
		try {
			await setupApi.stepNameservers({ ns1: ns1.trim(), ns2: ns2.trim() });
			toast.success('Nameservers configured successfully.');
			return true;
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to set nameservers.';
			return false;
		}
	}

	async function submitCloudflare(): Promise<boolean> {
		if (!cfApiToken.trim()) {
			error = 'Please enter your Cloudflare API token.';
			return false;
		}
		try {
			await setupApi.stepCloudflare({
				cf_api_token: cfApiToken.trim(),
				proxy_default: cfProxyDefault,
				auto_setup_on_create: cfAutoSetup
			});
			toast.success('Cloudflare token verified and saved.');
			return true;
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to configure Cloudflare.';
			return false;
		}
	}

	async function submitMcp(): Promise<boolean> {
		try {
			const res = await setupApi.stepMcp();
			mcpApiKey = res.api_key;
			mcpUrl = res.mcp_url;
			mcpConnectorUrl = res.connector_url;
			mcpGenerated = true;
			toast.success('MCP API key generated. Copy it now — it won\'t be shown again.');
			// Return false to prevent auto-advance. The user must click "Continue"
			// after copying the API key, which calls handleSkip() to advance.
			return false;
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to generate MCP key.';
			return false;
		}
	}

	async function copyToClipboard(text: string, type: 'key' | 'config') {
		try {
			await navigator.clipboard.writeText(text);
			if (type === 'key') {
				mcpCopiedKey = true;
				setTimeout(() => (mcpCopiedKey = false), 2000);
			} else {
				mcpCopiedConfig = true;
				setTimeout(() => (mcpCopiedConfig = false), 2000);
			}
			toast.success('Copied to clipboard!');
		} catch {
			toast.error('Failed to copy. Please select and copy manually.');
		}
	}

	function getMcpConfig(): string {
		return JSON.stringify(
			{
				mcpServers: {
					amira: {
						url: mcpUrl,
						headers: { Authorization: `Bearer ${mcpApiKey}` }
					}
				}
			},
			null,
			2
		);
	}

	function getClaudeCodeCmd(): string {
		return `claude mcp add --transport http amira ${mcpUrl} \\\n  --header "Authorization: Bearer ${mcpApiKey}"`;
	}

	async function handleNext() {
		error = '';
		loading = true;

		try {
			let success = true;

			switch (currentStep) {
				case 1:
					success = await submitHostname();
					break;
				case 2:
					success = await submitDnsProvider();
					break;
				case 3:
					if (dnsProvider === 'cloudflare') {
						success = await submitCloudflare();
					} else {
						success = await submitNameservers();
					}
					break;
				case 4:
					success = await submitMcp();
					break;
			}

			if (success) {
				if (!completedSteps.includes(currentStep)) {
					completedSteps = [...completedSteps, currentStep];
				}
				currentStep = Math.min(currentStep + 1, TOTAL_STEPS - 1);
			}
		} finally {
			loading = false;
		}
	}

	function handleSkip() {
		error = '';
		currentStep = Math.min(currentStep + 1, TOTAL_STEPS - 1);
	}

	function handleBack() {
		// Prevent going back during active finalization
		if (currentStep === 5 && finalizeStarted && !allTasksFinished) return;
		// Don't go back from Complete to Finalizing — skip to MCP step instead
		if (currentStep === 6) {
			currentStep = 4;
			return;
		}
		error = '';
		currentStep = Math.max(currentStep - 1, 0);
	}

	function retryFinalization() {
		finalizeStarted = false;
		finalizeTasks = [
			{ label: 'Syncing DNS records', status: 'pending' },
			{ label: 'Provisioning SSL certificate', status: 'pending' },
			{ label: 'Finalizing configuration', status: 'pending' }
		];
		finalizeComplete = false;
		panelUrl = '';
	}

	function handleFinalizeContinue() {
		currentStep = 6;
	}
</script>

<!-- Progress Indicator -->
<div class="mb-8">
	<div class="flex items-center justify-between mb-3">
		<span class="text-sm font-medium text-muted-foreground">
			Step {currentStep + 1} of {TOTAL_STEPS}
		</span>
		<span class="text-sm text-muted-foreground">{progressPercent}%</span>
	</div>
	<!-- Progress bar -->
	<div class="h-2 w-full rounded-full bg-muted">
		<div
			class="h-2 rounded-full bg-primary transition-all duration-500 ease-out"
			style="width: {progressPercent}%"
		></div>
	</div>
	<!-- Step dots -->
	<div class="mt-4 flex items-center justify-between">
		{#each STEPS as step, i}
			<button
				type="button"
				class="flex flex-col items-center gap-1.5 group"
				disabled={i > currentStep}
				onclick={() => {
					if (i <= currentStep && !(currentStep === 5 && finalizeStarted && !allTasksFinished)) {
						error = '';
						currentStep = i;
					}
				}}
				aria-label="Go to {step.label}"
			>
				<div
					class="flex h-8 w-8 items-center justify-center rounded-full border-2 transition-all duration-300
						{i < currentStep
						? 'border-primary bg-primary text-primary-foreground'
						: i === currentStep
							? 'border-primary bg-primary/10 text-primary'
							: 'border-muted-foreground/30 bg-background text-muted-foreground/50'}"
				>
					{#if i < currentStep && completedSteps.includes(i)}
						<CheckCircle class="h-4 w-4" />
					{:else if i < currentStep}
						<SkipForward class="h-3.5 w-3.5" />
					{:else}
						<step.icon class="h-3.5 w-3.5" />
					{/if}
				</div>
				<span
					class="hidden text-xs font-medium sm:block
						{i === currentStep
						? 'text-primary'
						: i < currentStep
							? 'text-foreground'
							: 'text-muted-foreground/50'}"
				>
					{step.label}
				</span>
			</button>
			{#if i < STEPS.length - 1}
				<div
					class="hidden h-px flex-1 sm:block mx-2
						{i < currentStep ? 'bg-primary' : 'bg-muted-foreground/20'}"
				></div>
			{/if}
		{/each}
	</div>
</div>

<!-- Error Alert -->
{#if error}
	<Alert.Root variant="destructive" class="mb-4">
		<AlertCircle class="h-4 w-4" />
		<Alert.Title>Error</Alert.Title>
		<Alert.Description>{error}</Alert.Description>
	</Alert.Root>
{/if}

<!-- Step Content -->
<Card.Root class="border-border/50 shadow-lg">
	{#if currentStep === 0}
		<!-- Step 0: Welcome -->
		<Card.Header class="text-center pb-2">
			<div
				class="mx-auto mb-4 flex h-16 w-16 items-center justify-center rounded-full bg-primary/10"
			>
				<Rocket class="h-8 w-8 text-primary" />
			</div>
			<Card.Title class="text-2xl">Welcome to Amira Solo</Card.Title>
			<Card.Description class="text-base">
				Let's get your server configured. This wizard will guide you through the essential settings
				to get your hosting panel up and running.
			</Card.Description>
		</Card.Header>
		<Card.Content class="space-y-4">
			<div class="rounded-lg bg-muted/50 p-4 text-sm text-muted-foreground">
				<p class="mb-3 font-medium text-foreground">You'll configure:</p>
				<ul class="space-y-2">
					<li class="flex items-center gap-2">
						<Globe class="h-4 w-4 text-primary" />
						<span>Panel hostname for accessing your control panel</span>
					</li>
					<li class="flex items-center gap-2">
						<Cloud class="h-4 w-4 text-primary" />
						<span>DNS provider (self-managed or Cloudflare)</span>
					</li>
					<li class="flex items-center gap-2">
						<Plug class="h-4 w-4 text-primary" />
						<span>MCP connection for AI-powered management</span>
					</li>
				</ul>
			</div>
			<p class="text-sm text-muted-foreground">
				SSL certificates and DNS records will be configured automatically during finalization. Each
				step is optional -- you can skip and configure later from admin settings.
			</p>
		</Card.Content>
		<Separator />
		<Card.Footer class="flex justify-end pt-4">
			<Button onclick={handleNext} class="gap-2">
				Get Started
				<ArrowRight class="h-4 w-4" />
			</Button>
		</Card.Footer>
	{:else if currentStep === 1}
		<!-- Step 1: Hostname -->
		<Card.Header>
			<div class="flex items-center gap-3">
				<div class="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10">
					<Globe class="h-5 w-5 text-primary" />
				</div>
				<div>
					<Card.Title>Panel Hostname</Card.Title>
					<Card.Description>Set the hostname users will use to access this panel</Card.Description>
				</div>
			</div>
		</Card.Header>
		<Card.Content class="space-y-4">
			<div class="space-y-2">
				<Label for="hostname">Hostname</Label>
				<Input
					id="hostname"
					type="text"
					placeholder="panel.example.com"
					bind:value={hostname}
					disabled={loading}
				/>
				<p class="text-xs text-muted-foreground">
					This is the domain or subdomain that points to your server. Make sure DNS is already
					configured to point to this server's IP address.
				</p>
			</div>
			<div class="space-y-2">
				<Label for="admin-email">Admin Email</Label>
				<Input
					id="admin-email"
					type="email"
					placeholder="admin@example.com"
					bind:value={adminEmail}
					disabled={loading}
				/>
				<p class="text-xs text-muted-foreground">
					Becomes your login email when setup finishes (the username <code>admin</code> keeps working). Also used for Let's Encrypt and admin notifications.
				</p>
			</div>
		</Card.Content>
		<Separator />
		<Card.Footer class="flex justify-between pt-4">
			<Button variant="outline" onclick={handleBack} class="gap-2" disabled={loading}>
				<ArrowLeft class="h-4 w-4" />
				Back
			</Button>
			<div class="flex gap-2">
				<Button variant="ghost" onclick={handleSkip} class="gap-2" disabled={loading}>
					Skip
					<SkipForward class="h-4 w-4" />
				</Button>
				<Button onclick={handleNext} class="gap-2" disabled={loading}>
					{#if loading}
						<Loader2 class="h-4 w-4 animate-spin" />
						Saving...
					{:else}
						Next
						<ArrowRight class="h-4 w-4" />
					{/if}
				</Button>
			</div>
		</Card.Footer>
	{:else if currentStep === 2}
		<!-- Step 2: DNS Provider -->
		<Card.Header>
			<div class="flex items-center gap-3">
				<div class="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10">
					<Cloud class="h-5 w-5 text-primary" />
				</div>
				<div>
					<Card.Title>DNS Provider</Card.Title>
					<Card.Description>Choose how DNS will be managed for your domains</Card.Description>
				</div>
			</div>
		</Card.Header>
		<Card.Content class="space-y-4">
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<button
					type="button"
					class="flex flex-col items-center gap-3 rounded-lg border-2 p-6 text-center transition-all hover:bg-muted/50
						{dnsProvider === 'self_managed' ? 'border-primary bg-primary/5' : 'border-border'}"
					onclick={() => selectDnsProvider('self_managed')}
					disabled={loading}
				>
					<div
						class="flex h-12 w-12 items-center justify-center rounded-full
						{dnsProvider === 'self_managed' ? 'bg-primary/10' : 'bg-muted'}"
					>
						<Network
							class="h-6 w-6 {dnsProvider === 'self_managed'
								? 'text-primary'
								: 'text-muted-foreground'}"
						/>
					</div>
					<div>
						<p class="font-semibold">Self-managed (PowerDNS)</p>
						<p class="text-xs text-muted-foreground mt-1">
							Use your own nameservers with PowerDNS for full DNS control
						</p>
					</div>
				</button>

				<button
					type="button"
					class="flex flex-col items-center gap-3 rounded-lg border-2 p-6 text-center transition-all hover:bg-muted/50
						{dnsProvider === 'cloudflare' ? 'border-primary bg-primary/5' : 'border-border'}"
					onclick={() => selectDnsProvider('cloudflare')}
					disabled={loading}
				>
					<div
						class="flex h-12 w-12 items-center justify-center rounded-full
						{dnsProvider === 'cloudflare' ? 'bg-orange-500/10' : 'bg-muted'}"
					>
						<Cloud
							class="h-6 w-6 {dnsProvider === 'cloudflare'
								? 'text-orange-500'
								: 'text-muted-foreground'}"
						/>
					</div>
					<div>
						<p class="font-semibold">Cloudflare</p>
						<p class="text-xs text-muted-foreground mt-1">
							Auto-manage DNS records via Cloudflare API with proxy and DDNS support
						</p>
					</div>
				</button>
			</div>
		</Card.Content>
		<Separator />
		<Card.Footer class="flex justify-between pt-4">
			<Button variant="outline" onclick={handleBack} class="gap-2" disabled={loading}>
				<ArrowLeft class="h-4 w-4" />
				Back
			</Button>
			<div class="flex gap-2">
				<Button variant="ghost" onclick={handleSkip} class="gap-2" disabled={loading}>
					Skip
					<SkipForward class="h-4 w-4" />
				</Button>
				<Button onclick={handleNext} class="gap-2" disabled={loading}>
					{#if loading}
						<Loader2 class="h-4 w-4 animate-spin" />
						Saving...
					{:else}
						Next
						<ArrowRight class="h-4 w-4" />
					{/if}
				</Button>
			</div>
		</Card.Footer>
	{:else if currentStep === 3}
		<!-- Step 3: DNS Config (conditional) -->
		{#if dnsProvider === 'cloudflare'}
			<!-- Cloudflare Token -->
			<Card.Header>
				<div class="flex items-center gap-3">
					<div class="flex h-10 w-10 items-center justify-center rounded-lg bg-orange-500/10">
						<Cloud class="h-5 w-5 text-orange-500" />
					</div>
					<div>
						<Card.Title>Cloudflare API Token</Card.Title>
						<Card.Description
							>Enter your Cloudflare API token for DNS management</Card.Description
						>
					</div>
				</div>
			</Card.Header>
			<Card.Content class="space-y-4">
				<div class="space-y-2">
					<Label for="cf-token">API Token</Label>
					<Input
						id="cf-token"
						type="password"
						placeholder="Enter your Cloudflare API token"
						bind:value={cfApiToken}
						disabled={loading}
					/>
					<p class="text-xs text-muted-foreground">
						Create a token at
						<a
							href="https://dash.cloudflare.com/profile/api-tokens"
							target="_blank"
							rel="noopener noreferrer"
							class="text-primary underline">dash.cloudflare.com/profile/api-tokens</a
						>
						with <strong>Zone:DNS:Edit</strong> and <strong>Zone:Zone:Read</strong> permissions.
					</p>
				</div>
				<Separator />
				<div class="space-y-4">
					<div class="flex items-center justify-between">
						<div>
							<p class="text-sm font-medium">Proxy by default</p>
							<p class="text-xs text-muted-foreground">
								Send website visitors through Cloudflare (orange cloud) so its firewall protects your sites
							</p>
						</div>
						<Switch bind:checked={cfProxyDefault} disabled={loading} />
					</div>
					<div class="flex items-center justify-between">
						<div>
							<p class="text-sm font-medium">Auto-setup on domain create</p>
							<p class="text-xs text-muted-foreground">
								Automatically configure Cloudflare DNS when adding domains
							</p>
						</div>
						<Switch bind:checked={cfAutoSetup} disabled={loading} />
					</div>
				</div>
			</Card.Content>
		{:else}
			<!-- Nameservers -->
			<Card.Header>
				<div class="flex items-center gap-3">
					<div class="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10">
						<Network class="h-5 w-5 text-primary" />
					</div>
					<div>
						<Card.Title>Nameservers</Card.Title>
						<Card.Description>Configure the nameservers for hosted domains</Card.Description>
					</div>
				</div>
			</Card.Header>
			<Card.Content class="space-y-4">
				<div class="space-y-2">
					<Label for="ns1">Primary Nameserver (NS1)</Label>
					<Input
						id="ns1"
						type="text"
						placeholder="ns1.example.com"
						bind:value={ns1}
						disabled={loading}
					/>
				</div>
				<div class="space-y-2">
					<Label for="ns2">Secondary Nameserver (NS2)</Label>
					<Input
						id="ns2"
						type="text"
						placeholder="ns2.example.com"
						bind:value={ns2}
						disabled={loading}
					/>
				</div>
				<p class="text-xs text-muted-foreground">
					These nameservers will be used for all domains hosted on this server. Both should have A
					records pointing to your server's IP address.
				</p>
			</Card.Content>
		{/if}
		<Separator />
		<Card.Footer class="flex justify-between pt-4">
			<Button variant="outline" onclick={handleBack} class="gap-2" disabled={loading}>
				<ArrowLeft class="h-4 w-4" />
				Back
			</Button>
			<div class="flex gap-2">
				<Button variant="ghost" onclick={handleSkip} class="gap-2" disabled={loading}>
					Skip
					<SkipForward class="h-4 w-4" />
				</Button>
				<Button onclick={handleNext} class="gap-2" disabled={loading}>
					{#if loading}
						<Loader2 class="h-4 w-4 animate-spin" />
						Saving...
					{:else}
						Next
						<ArrowRight class="h-4 w-4" />
					{/if}
				</Button>
			</div>
		</Card.Footer>
	{:else if currentStep === 4}
		<!-- Step 4: MCP Connection -->
		<Card.Header>
			<div class="flex items-center gap-3">
				<div class="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10">
					<Plug class="h-5 w-5 text-primary" />
				</div>
				<div>
					<Card.Title>MCP Connection</Card.Title>
					<Card.Description
						>Generate an API key for AI-powered server management</Card.Description
					>
				</div>
			</div>
		</Card.Header>
		<Card.Content class="space-y-4">
			{#if !mcpGenerated}
				<div class="rounded-lg bg-muted/50 p-4 text-sm text-muted-foreground">
					<p class="mb-3 font-medium text-foreground">What is MCP?</p>
					<p class="mb-3">
						The Model Context Protocol (MCP) lets AI assistants like Claude manage your server
						directly -- creating domains, deploying apps, managing databases, and more.
					</p>
					<p>
						Generating an API key here gives you a ready-to-use configuration for Claude Desktop,
						Claude Code, or claude.ai connectors.
					</p>
				</div>
			{:else}
				<Alert.Root class="border-amber-500/50 bg-amber-500/5">
					<AlertCircle class="h-4 w-4 text-amber-500" />
					<Alert.Title class="text-amber-600 dark:text-amber-400">Save your API key</Alert.Title>
					<Alert.Description class="text-amber-600/80 dark:text-amber-400/80">
						This key is shown only once. Copy it now -- you won't be able to see it again.
					</Alert.Description>
				</Alert.Root>

				<div class="space-y-2">
					<Label>API Key</Label>
					<div class="flex items-center gap-2">
						<code
							class="flex-1 rounded-md border bg-muted/50 px-3 py-2 text-sm font-mono break-all"
						>
							{mcpApiKey}
						</code>
						<Button variant="outline" size="icon" onclick={() => copyToClipboard(mcpApiKey, 'key')}>
							{#if mcpCopiedKey}
								<Check class="h-4 w-4 text-green-500" />
							{:else}
								<Copy class="h-4 w-4" />
							{/if}
						</Button>
					</div>
				</div>

				<div class="space-y-2">
					<Label>MCP configuration for Cursor (<code class="text-xs">~/.cursor/mcp.json</code>)</Label>
					<div class="relative">
						<pre
							class="rounded-md border bg-muted/50 px-3 py-2 text-xs font-mono overflow-x-auto whitespace-pre">{getMcpConfig()}</pre>
						<Button
							variant="outline"
							size="icon"
							class="absolute right-2 top-2"
							onclick={() => copyToClipboard(getMcpConfig(), 'config')}
						>
							{#if mcpCopiedConfig}
								<Check class="h-4 w-4 text-green-500" />
							{:else}
								<Copy class="h-4 w-4" />
							{/if}
						</Button>
					</div>
					<p class="text-xs text-muted-foreground">
						Other tools that take a URL and headers use the same values.
					</p>
				</div>

				<div class="space-y-2">
					<Label>Claude Code</Label>
					<div class="relative">
						<pre class="rounded-md border bg-muted/50 px-3 py-2 pr-12 text-xs font-mono overflow-x-auto whitespace-pre">{getClaudeCodeCmd()}</pre>
						<Button
							variant="outline"
							size="icon"
							class="absolute right-2 top-2"
							onclick={() => copyToClipboard(getClaudeCodeCmd(), 'config')}
						>
							<Copy class="h-4 w-4" />
							<span class="sr-only">Copy command</span>
						</Button>
					</div>
					<p class="text-xs text-muted-foreground">
						Claude.ai and Claude Desktop don't need a key: open Settings &rarr; Connectors &rarr;
						Add custom connector, paste <code class="text-xs">{mcpConnectorUrl || mcpUrl}</code> and sign in
						with your panel login.
					</p>
				</div>

				<div class="space-y-2">
					<Label>MCP Server URL</Label>
					<div class="rounded-lg bg-muted/50 p-3 text-xs font-mono">
						<p>{mcpUrl}</p>
						<p class="text-[10px] text-muted-foreground/70 mt-1">Use this URL for Claude.ai and Claude Desktop connectors, Claude Code and Cursor</p>
					</div>
				</div>
			{/if}
		</Card.Content>
		<Separator />
		<Card.Footer class="flex justify-between pt-4">
			<Button variant="outline" onclick={handleBack} class="gap-2" disabled={loading}>
				<ArrowLeft class="h-4 w-4" />
				Back
			</Button>
			<div class="flex gap-2">
				{#if !mcpGenerated}
					<Button variant="ghost" onclick={handleSkip} class="gap-2" disabled={loading}>
						Skip
						<SkipForward class="h-4 w-4" />
					</Button>
					<Button onclick={handleNext} class="gap-2" disabled={loading}>
						{#if loading}
							<Loader2 class="h-4 w-4 animate-spin" />
							Generating...
						{:else}
							<Key class="h-4 w-4" />
							Generate API Key
						{/if}
					</Button>
				{:else}
					<Button onclick={handleSkip} class="gap-2">
						Continue
						<ArrowRight class="h-4 w-4" />
					</Button>
				{/if}
			</div>
		</Card.Footer>
	{:else if currentStep === 5}
		<!-- Step 5: Finalizing -->
		<Card.Header class="text-center pb-2">
			<div
				class="mx-auto mb-4 flex h-16 w-16 items-center justify-center rounded-full bg-primary/10"
			>
				{#if finalizeComplete}
					<CheckCircle class="h-8 w-8 text-green-500" />
				{:else}
					<Loader2 class="h-8 w-8 text-primary animate-spin" />
				{/if}
			</div>
			<Card.Title class="text-2xl">
				{finalizeComplete ? 'All done!' : 'Setting up your panel...'}
			</Card.Title>
			<Card.Description class="text-base">
				{finalizeComplete
					? 'Your panel has been configured and is ready to use.'
					: 'Please wait while we finalize your server configuration.'}
			</Card.Description>
		</Card.Header>
		<Card.Content>
			<div class="space-y-4">
				{#each finalizeTasks as task}
					<div
						class="flex items-start gap-3 rounded-lg border border-border/50 p-4 transition-all duration-300
						{task.status === 'running' ? 'border-primary/50 bg-primary/5' : ''}
						{task.status === 'done' ? 'border-green-500/30 bg-green-500/5' : ''}
						{task.status === 'error' ? 'border-red-500/30 bg-red-500/5' : ''}"
					>
						<div class="mt-0.5 flex-shrink-0">
							{#if task.status === 'pending'}
								<Circle class="h-5 w-5 text-muted-foreground/40" />
							{:else if task.status === 'running'}
								<Loader2 class="h-5 w-5 text-primary animate-spin" />
							{:else if task.status === 'done'}
								<CheckCircle class="h-5 w-5 text-green-500" />
							{:else if task.status === 'skipped'}
								<SkipForward class="h-5 w-5 text-muted-foreground" />
							{:else if task.status === 'error'}
								<AlertCircle class="h-5 w-5 text-red-500" />
							{/if}
						</div>
						<div class="flex-1 min-w-0">
							<p
								class="text-sm font-medium
								{task.status === 'pending' ? 'text-muted-foreground' : ''}
								{task.status === 'running' ? 'text-foreground' : ''}
								{task.status === 'done' ? 'text-green-600 dark:text-green-400' : ''}
								{task.status === 'skipped' ? 'text-muted-foreground' : ''}
								{task.status === 'error' ? 'text-red-600 dark:text-red-400' : ''}"
							>
								{task.label}
							</p>
							{#if task.message}
								<p
									class="text-xs mt-0.5
									{task.status === 'error' ? 'text-red-500/80' : 'text-muted-foreground'}"
								>
									{task.message}
								</p>
							{/if}
						</div>
					</div>
				{/each}
			</div>
		</Card.Content>
		{#if finalizeComplete}
			<Separator />
			<Card.Footer class="flex justify-end pt-4">
				<Button onclick={handleFinalizeContinue} class="gap-2">
					Continue
					<ArrowRight class="h-4 w-4" />
				</Button>
			</Card.Footer>
		{:else if allTasksFinished && !finalizeComplete}
			<Separator />
			<Card.Footer class="flex justify-between pt-4">
				<Button variant="outline" onclick={handleBack} class="gap-2">
					<ArrowLeft class="h-4 w-4" />
					Back
				</Button>
				<Button onclick={retryFinalization} class="gap-2">
					<Loader2 class="h-4 w-4" />
					Retry
				</Button>
			</Card.Footer>
		{/if}
	{:else if currentStep === 6}
		<!-- Step 6: Complete -->
		<Card.Header class="text-center pb-2">
			<div
				class="mx-auto mb-4 flex h-16 w-16 items-center justify-center rounded-full bg-green-500/10"
			>
				<CheckCircle class="h-8 w-8 text-green-500" />
			</div>
			<Card.Title class="text-2xl">Setup Complete</Card.Title>
			<Card.Description class="text-base">
				Your panel is ready to use. Here's a summary of what was configured.
			</Card.Description>
		</Card.Header>
		<Card.Content>
			{#if panelUrl}
				<div class="mb-4 rounded-lg border border-green-500/30 bg-green-500/5 p-4 text-center">
					<p class="text-sm text-muted-foreground mb-1">Your panel is ready at</p>
					<a
						href={panelUrl}
						target="_blank"
						rel="noopener noreferrer"
						class="text-lg font-semibold text-primary hover:underline inline-flex items-center gap-1.5"
					>
						{panelUrl}
						<ExternalLink class="h-4 w-4" />
					</a>
					{#if loginEmail}
						<p class="mt-2 text-sm text-muted-foreground">
							Sign in as <span class="font-medium text-foreground">{loginEmail}</span> with your current password.
						</p>
					{/if}
				</div>
			{/if}

			<div class="space-y-3">
				<div class="flex items-center justify-between rounded-lg border border-border/50 p-3">
					<div class="flex items-center gap-2">
						<Globe class="h-4 w-4 text-muted-foreground" />
						<span class="text-sm font-medium">Hostname</span>
					</div>
					{#if completedSteps.includes(1)}
						<span class="text-sm text-green-600 dark:text-green-400">{hostname}</span>
					{:else}
						<span class="text-sm text-muted-foreground">Skipped</span>
					{/if}
				</div>

				<div class="flex items-center justify-between rounded-lg border border-border/50 p-3">
					<div class="flex items-center gap-2">
						<Cloud class="h-4 w-4 text-muted-foreground" />
						<span class="text-sm font-medium">DNS Provider</span>
					</div>
					{#if completedSteps.includes(2)}
						<span class="text-sm text-green-600 dark:text-green-400">
							{dnsProvider === 'cloudflare' ? 'Cloudflare' : 'Self-managed'}
						</span>
					{:else}
						<span class="text-sm text-muted-foreground">Skipped</span>
					{/if}
				</div>

				<div class="flex items-center justify-between rounded-lg border border-border/50 p-3">
					<div class="flex items-center gap-2">
						<Network class="h-4 w-4 text-muted-foreground" />
						<span class="text-sm font-medium">
							{dnsProvider === 'cloudflare' ? 'Cloudflare' : 'Nameservers'}
						</span>
					</div>
					{#if completedSteps.includes(3)}
						{#if dnsProvider === 'cloudflare'}
							<span class="text-sm text-green-600 dark:text-green-400">Connected</span>
						{:else}
							<span class="text-sm text-green-600 dark:text-green-400">{ns1}, {ns2}</span>
						{/if}
					{:else}
						<span class="text-sm text-muted-foreground">Skipped</span>
					{/if}
				</div>

				<div class="flex items-center justify-between rounded-lg border border-border/50 p-3">
					<div class="flex items-center gap-2">
						<Plug class="h-4 w-4 text-muted-foreground" />
						<span class="text-sm font-medium">MCP Connection</span>
					</div>
					{#if completedSteps.includes(4)}
						<span class="text-sm text-green-600 dark:text-green-400">Key generated</span>
					{:else}
						<span class="text-sm text-muted-foreground">Skipped</span>
					{/if}
				</div>
			</div>

			<div class="mt-4 rounded-lg bg-muted/50 p-3 text-xs text-muted-foreground">
				<p>
					You can change any of these settings later from the admin panel under
					<strong>Administration &rarr; Settings</strong>.
				</p>
			</div>
		</Card.Content>
		<Separator />
		<Card.Footer class="flex justify-between pt-4">
			<Button variant="outline" onclick={handleBack} class="gap-2">
				<ArrowLeft class="h-4 w-4" />
				Back
			</Button>
			{#if panelUrl}
				<Button onclick={() => (window.location.href = panelUrl)} class="gap-2">
					Open Panel
					<ExternalLink class="h-4 w-4" />
				</Button>
			{:else}
				<Button onclick={() => goto('/login')} class="gap-2">
					Go to Dashboard
					<ArrowRight class="h-4 w-4" />
				</Button>
			{/if}
		</Card.Footer>
	{/if}
</Card.Root>
