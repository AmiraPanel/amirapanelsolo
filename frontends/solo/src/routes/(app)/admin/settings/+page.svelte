<script lang="ts">
	import BotCheckCard from '$lib/components/common/bot-check-card.svelte';
	import { branding } from '$lib/stores/branding';
	import { auth } from '$lib/stores/auth';
	import { pageTitle } from '$lib/utils/title';
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { toast } from 'svelte-sonner';
	import { Save, RefreshCw, Upload, CheckCircle, AlertTriangle, Package, Plus, Trash2, Shield, ShieldAlert, ShieldCheck, Globe, ExternalLink, Cloud, CloudOff, Info, Loader2, Key, Download, X, Network } from '@lucide/svelte';
	import { settingsApi, phpVersionsApi, type PanelSettings, type PhpVersionInfo } from '$lib/api/settings';
	import { updatesApi, type UpdateInfo, type CurrentVersion } from '$lib/api/updates';
	import { IS_COMMUNITY } from '$lib/edition';
	// Solo Full (the Community export replaces it with a counterpart that renders nothing).
	import AiSettingsTab from '$lib/components/ai/ai-settings-tab.svelte';
	import { domainsApi } from '$lib/api/domains';
	import { cloudflareApi } from '$lib/api/cloudflare';
	import type { Domain, DomainCfConfig, GlobalCfConfig } from '$lib/types';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { api } from '$lib/api/client';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Switch } from '$lib/components/ui/switch';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Textarea } from '$lib/components/ui/textarea';
	import * as Card from '$lib/components/ui/card';
	import * as Tabs from '$lib/components/ui/tabs';
	import * as Select from '$lib/components/ui/select';
	import * as Table from '$lib/components/ui/table';
	import { Badge } from '$lib/components/ui/badge';
	import * as Alert from '$lib/components/ui/alert';

	let loading = $state(true);
	let saving = $state(false);
	let settings = $state<PanelSettings>({});
	// `?tab=ai` (etc.) opens a tab directly, e.g. from Settings → AI Security Guard.
	const SETTINGS_TABS = ['general', 'email', 'dns', 'ssl', 'php', 'security', 'backups', 'ai', 'branding', 'updates'];
	const requestedTab = page.url.searchParams.get('tab') ?? '';
	let activeTab = $state(
		SETTINGS_TABS.includes(requestedTab) && !(requestedTab === 'ai' && IS_COMMUNITY) ? requestedTab : 'general'
	);

	// Editable copies of settings by category
	let general = $state<Record<string, string>>({});
	let email = $state<Record<string, string>>({});
	let php = $state<Record<string, string>>({});
	let security = $state<Record<string, string>>({});
	// "Enforce 2FA" can only be switched on by an owner who already uses 2FA
	// (the API refuses it otherwise: they would be locked into the setup page).
	let ownTotpEnabled = $state(false);
	$effect(() => auth.subscribe((s) => (ownTotpEnabled = !!s.user?.totp_enabled)));
	let backups = $state<Record<string, string>>({});

	// Branding
	let brandingForm = $state<Record<string, string>>({});
	let logoPreview = $state<string | null>(null);
	let faviconPreview = $state<string | null>(null);
	let loginBgPreview = $state<string | null>(null);
	let uploadingLogo = $state(false);
	let uploadingFavicon = $state(false);
	let uploadingLoginBg = $state(false);

	// Admin IP allowlist (persisted as security.admin_allowed_ips: a JSON array
	// serialized into a single settings string, e.g. '["203.0.113.9","10.0.0.0/8"]').
	// An empty list disables the restriction; a non-empty list is enforced on
	// every request, sign-in and refresh of the administrator account.
	let ipAllowlist = $state<string[]>([]);
	/** `admin_ip_allowlist_api`: also cover the admin's API keys and AI connectors (OAuth). */
	let allowlistCoversKeys = $state(false);
	let newIp = $state('');
	let savingAllowlist = $state(false);
	/** Inline error text straight from the settings endpoint (422 body). */
	let allowlistError = $state<string | null>(null);
	/** Caller IP parsed out of the backend's lockout refusal, for one-click fix. */
	let lockoutIp = $state<string | null>(null);

	// Updates
	let currentVersion = $state<CurrentVersion | null>(null);
	let updates = $state<UpdateInfo[]>([]);
	let updatesLoading = $state(false);
	let updatesLoaded = $state(false);
	let checking = $state(false);

	// DNS / Cloudflare
	let dnsLoading = $state(false);
	let dnsLoaded = $state(false);
	let domainCfStatuses = $state<Array<{ domain: Domain; cfConfig: DomainCfConfig | null }>>([]);

	// Global Cloudflare Token
	let globalCfConfig = $state<GlobalCfConfig | null>(null);
	let globalCfLoading = $state(false);
	let globalCfLoaded = $state(false);
	let globalTokenInput = $state('');
	let globalTokenConnecting = $state(false);
	let globalTokenVerifying = $state(false);
	let globalTokenUpdating = $state(false);
	let showRemoveGlobalCf = $state(false);

	// PHP Version Management
	let phpVersions = $state<PhpVersionInfo[]>([]);
	let phpDefaultVersion = $state('8.3');
	let phpLoading = $state(false);
	let phpLoaded = $state(false);
	let phpInstalling = $state<string | null>(null);
	let phpUninstalling = $state<string | null>(null);
	let phpSettingDefault = $state<string | null>(null);

	// Public address (servers behind NAT)
	type PublicIpStatus = {
		server_ipv4: string;
		behind_nat: boolean;
		record_ipv4: string;
		override_ipv4: string | null;
		/** Public sending addresses on this server that carry all mail (Email IP pool). */
		mail_addresses?: string[];
	};
	let publicIp = $state<PublicIpStatus | null>(null);
	let publicIpLoading = $state(false);
	let publicIpSaving = $state(false);
	let publicIpOverride = $state('');

	async function loadPublicIp() {
		publicIpLoading = true;
		try {
			publicIp = await api.get<PublicIpStatus>('/admin/settings/public-ip');
			publicIpOverride = publicIp.override_ipv4 ?? '';
		} catch {
			publicIp = null;
		} finally {
			publicIpLoading = false;
		}
	}

	async function savePublicIp(value: string | null) {
		publicIpSaving = true;
		try {
			publicIp = await api.put<PublicIpStatus>('/admin/settings/public-ip', {
				override_ipv4: value
			});
			publicIpOverride = publicIp.override_ipv4 ?? '';
			toast.success(`DNS records now use ${publicIp.record_ipv4}`);
		} catch (err) {
			toast.error('Could not save the public address', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			publicIpSaving = false;
		}
	}

	// Panel SSL
	let panelSslLoading = $state(false);
	let panelSslProvisioning = $state(false);
	let panelSslStatus = $state<{ has_ssl: boolean; hostname: string; expires?: string; cert_path?: string } | null>(null);

	async function loadPanelSslStatus() {
		panelSslLoading = true;
		try {
			panelSslStatus = await api.get('/admin/settings/panel-ssl/status');
		} catch {
			panelSslStatus = null;
		} finally {
			panelSslLoading = false;
		}
	}

	async function provisionPanelSsl() {
		panelSslProvisioning = true;
		try {
			const res: any = await api.post('/admin/settings/panel-ssl');
			toast.success(res.message || 'SSL certificate provisioned');
			await loadPanelSslStatus();
		} catch (err) {
			toast.error('SSL provisioning failed', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			panelSslProvisioning = false;
		}
	}

	onMount(async () => {
		try {
			settings = await settingsApi.getAll();
			general = { ...(settings.general ?? {}) };
			email = { ...(settings.email ?? {}) };
			php = { ...(settings.php ?? {}) };
			security = { ...(settings.security ?? {}) };
			backups = { ...(settings.backups ?? {}) };
			ipAllowlist = parseIpAllowlist(security.admin_allowed_ips);
			allowlistCoversKeys =
				(security.admin_ip_allowlist_api ?? settings.general?.admin_ip_allowlist_api) === 'true';
			// Initialize branding form from settings
			const b = settings.branding ?? {};
			brandingForm = { ...b };
			logoPreview = b.logo_url || null;
			faviconPreview = b.favicon_url || null;
			loginBgPreview = b.login_background_url || null;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load settings');
		} finally {
			loading = false;
		}
	});

	// Load updates / DNS when tab switches
	$effect(() => {
		if (activeTab === 'updates' && !updatesLoaded) {
			loadUpdates();
		}
		if (activeTab === 'dns' && !dnsLoaded && !dnsLoading) {
			loadDnsStatus();
		}
		if (activeTab === 'dns' && !publicIp && !publicIpLoading) {
			loadPublicIp();
		}
		if (activeTab === 'dns' && !globalCfLoaded && !globalCfLoading) {
			loadGlobalCfConfig();
		}
		if (activeTab === 'php' && !phpLoaded && !phpLoading) {
			loadPhpVersions();
		}
		if (activeTab === 'ssl' && !panelSslStatus && !panelSslLoading) {
			loadPanelSslStatus();
		}
	});

	async function loadUpdates() {
		updatesLoading = true;
		try {
			const [ver, list] = await Promise.all([
				updatesApi.current(),
				updatesApi.list()
			]);
			currentVersion = ver;
			updates = list;
			updatesLoaded = true;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load update info');
		} finally {
			updatesLoading = false;
		}
	}

	async function loadPhpVersions() {
		phpLoading = true;
		try {
			const res = await phpVersionsApi.listVersions();
			phpVersions = res.versions;
			phpDefaultVersion = res.default_version;
			phpLoaded = true;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load PHP versions');
		} finally {
			phpLoading = false;
		}
	}

	async function handleInstallPhp(version: string) {
		phpInstalling = version;
		try {
			await phpVersionsApi.installVersion(version);
			toast.success(`PHP ${version} installed successfully`);
			await loadPhpVersions();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : `Failed to install PHP ${version}`);
		} finally {
			phpInstalling = null;
		}
	}

	async function handleUninstallPhp(version: string) {
		phpUninstalling = version;
		try {
			await phpVersionsApi.uninstallVersion(version);
			toast.success(`PHP ${version} uninstalled successfully`);
			await loadPhpVersions();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : `Failed to uninstall PHP ${version}`);
		} finally {
			phpUninstalling = null;
		}
	}

	async function handleSetDefaultPhp(version: string) {
		phpSettingDefault = version;
		try {
			await phpVersionsApi.setDefault(version);
			toast.success(`Default PHP version set to ${version}`);
			await loadPhpVersions();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : `Failed to set default PHP version`);
		} finally {
			phpSettingDefault = null;
		}
	}

	async function loadDnsStatus() {
		dnsLoading = true;
		try {
			const domains = await domainsApi.listAll();
			const results: Array<{ domain: Domain; cfConfig: DomainCfConfig | null }> = [];
			const BATCH_SIZE = 5;
			for (let i = 0; i < domains.length; i += BATCH_SIZE) {
				const batch = domains.slice(i, i + BATCH_SIZE);
				const batchResults = await Promise.all(
					batch.map(async (domain) => {
						try {
							const cfConfig = await cloudflareApi.getConfig(domain.id);
							return { domain, cfConfig };
						} catch {
							return { domain, cfConfig: null };
						}
					})
				);
				results.push(...batchResults);
			}
			domainCfStatuses = results;
			dnsLoaded = true;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load domain status');
		} finally {
			dnsLoading = false;
		}
	}

	async function loadGlobalCfConfig() {
		globalCfLoading = true;
		try {
			globalCfConfig = await cloudflareApi.getGlobalConfig();
			globalCfLoaded = true;
		} catch {
			// No global config set — that's fine
			globalCfConfig = null;
			globalCfLoaded = true;
		} finally {
			globalCfLoading = false;
		}
	}

	async function handleConnectGlobalToken() {
		const token = globalTokenInput.trim();
		if (!token) {
			toast.error('Please enter a Cloudflare API token');
			return;
		}
		globalTokenConnecting = true;
		try {
			globalCfConfig = await cloudflareApi.setGlobalToken({ cf_api_token: token });
			globalTokenInput = '';
			toast.success('Global Cloudflare token connected');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to connect token');
		} finally {
			globalTokenConnecting = false;
		}
	}

	async function handleVerifyGlobalToken() {
		globalTokenVerifying = true;
		try {
			globalCfConfig = await cloudflareApi.verifyGlobalToken();
			if (globalCfConfig?.verification_status === 'valid') {
				toast.success('Token verified successfully');
			} else {
				toast.error('Token verification failed');
			}
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to verify token');
		} finally {
			globalTokenVerifying = false;
		}
	}

	async function handleUpdateGlobalCf(field: string, value: boolean) {
		globalTokenUpdating = true;
		try {
			globalCfConfig = await cloudflareApi.updateGlobalConfig({ [field]: value });
			toast.success('Global Cloudflare settings updated');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update settings');
		} finally {
			globalTokenUpdating = false;
		}
	}

	async function handleRemoveGlobalCf() {
		try {
			await cloudflareApi.removeGlobalConfig();
			globalCfConfig = null;
			globalTokenInput = '';
			toast.success('Global Cloudflare token removed');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to remove token');
		}
	}

	async function handleCheckUpdates() {
		checking = true;
		try {
			const result = await updatesApi.check();
			if (result.update_available) {
				toast.success(`New version available: ${result.version}`);
				// Reload update list
				updates = await updatesApi.list();
			} else {
				toast.info('Panel is up to date');
			}
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to check for updates');
		} finally {
			checking = false;
		}
	}

	function parseIpAllowlist(raw: string | undefined): string[] {
		if (!raw) return [];
		try {
			const parsed: unknown = JSON.parse(raw);
			return Array.isArray(parsed) ? parsed.map((v) => String(v)) : [];
		} catch {
			return [];
		}
	}

	/**
	 * Mirrors the backend's accepted entries: a bare IPv4/IPv6 address or a
	 * CIDR range. Kept deliberately loose — the backend is the authority and
	 * returns a precise 422 for anything this lets through.
	 */
	function isValidIpOrCidr(entry: string): boolean {
		const [addr, prefix, ...rest] = entry.split('/');
		if (rest.length > 0 || !addr) return false;

		const isIpv4 =
			/^(\d{1,3}\.){3}\d{1,3}$/.test(addr) &&
			addr.split('.').every((o) => {
				const n = Number(o);
				return Number.isInteger(n) && n >= 0 && n <= 255;
			});
		const isIpv6 = addr.includes(':') && /^[0-9a-fA-F:.]+$/.test(addr);
		if (!isIpv4 && !isIpv6) return false;

		if (prefix === undefined) return true;
		if (!/^\d{1,3}$/.test(prefix)) return false;
		const bits = Number(prefix);
		return bits >= 0 && bits <= (isIpv4 ? 32 : 128);
	}

	/**
	 * Pull the caller's address out of the lockout refusal, e.g.
	 * "admin_allowed_ips does not include your current IP address (203.0.113.9);
	 * saving it would lock you out ...".
	 */
	function parseLockoutIp(message: string): string | null {
		const match = /current IP address \(([^)]+)\)/.exec(message);
		return match?.[1]?.trim() || null;
	}

	function addIpToAllowlist() {
		const entry = newIp.trim();
		if (!entry) return;
		if (!isValidIpOrCidr(entry)) {
			allowlistError = `'${entry}' is not a valid IP address or CIDR range`;
			return;
		}
		if (ipAllowlist.includes(entry)) {
			allowlistError = `'${entry}' is already in the allowlist`;
			return;
		}
		ipAllowlist = [...ipAllowlist, entry];
		newIp = '';
		allowlistError = null;
		lockoutIp = null;
	}

	function removeIpFromAllowlist(entry: string) {
		ipAllowlist = ipAllowlist.filter((i) => i !== entry);
		allowlistError = null;
		lockoutIp = null;
	}

	/**
	 * `extraIp` backs the "Add my IP and save" recovery action offered after the
	 * backend refuses a list that would lock the current caller out.
	 */
	async function saveIpAllowlist(extraIp?: string) {
		const list = extraIp && !ipAllowlist.includes(extraIp) ? [...ipAllowlist, extraIp] : ipAllowlist;
		savingAllowlist = true;
		allowlistError = null;
		lockoutIp = null;
		try {
			const serialized = JSON.stringify(list);
			await settingsApi.update({
				admin_allowed_ips: serialized,
				admin_ip_allowlist_api: allowlistCoversKeys ? 'true' : 'false'
			});
			ipAllowlist = list;
			security.admin_allowed_ips = serialized;
			security.admin_ip_allowlist_api = allowlistCoversKeys ? 'true' : 'false';
			toast.success(
				list.length === 0
					? 'Admin IP restriction disabled'
					: `Administrator restricted to ${list.length} entr${list.length === 1 ? 'y' : 'ies'}`
			);
		} catch (err) {
			const message = err instanceof Error ? err.message : 'Failed to save the IP allowlist';
			allowlistError = message;
			lockoutIp = parseLockoutIp(message);
			toast.error(message);
		} finally {
			savingAllowlist = false;
		}
	}

	async function handleSave() {
		saving = true;
		try {
			// admin_allowed_ips has its own save button (and its own lockout
			// guard server-side), so the bulk save never writes it back.
			const { admin_allowed_ips: _unusedAllowedIps, ...securityRest } = security;
			const merged: Record<string, unknown> = {
				...general,
				...email,
				...php,
				...securityRest,
				...backups
			};
			// Number inputs bind numbers; the API stores (and accepts) text.
			const allSettings: Record<string, string> = Object.fromEntries(
				Object.entries(merged).map(([k, v]) => [k, v === null || v === undefined ? '' : String(v)])
			);
			// smtp_pass is returned redacted ("[encrypted]") and is a protected
			// key server-side; sending it back made EVERY save fail with 400
			// once SMTP was configured. It is only settable via the setup wizard.
			delete allSettings.smtp_pass;
			await settingsApi.update(allSettings);
			toast.success('Settings saved');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to save settings');
		} finally {
			saving = false;
		}
	}

	async function handleSaveBranding() {
		saving = true;
		try {
			// Branding settings are stored as panel_settings with branding_ prefix keys
			const brandingSettings: Record<string, string> = {};
			for (const [key, value] of Object.entries(brandingForm)) {
				brandingSettings[key] = value;
			}
			await settingsApi.update(brandingSettings);
			toast.success('Branding settings saved');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to save branding');
		} finally {
			saving = false;
		}
	}

	async function handleFileUpload(
		event: Event,
		field: string,
		setPreview: (url: string) => void,
		setUploading: (v: boolean) => void
	) {
		const input = event.target as HTMLInputElement;
		const file = input.files?.[0];
		if (!file) return;

		setUploading(true);
		try {
			const formData = new FormData();
			formData.append('file', file);
			formData.append('purpose', field);
			const result = await api.postFormData<{ url: string }>('/admin/settings/upload', formData);
			brandingForm[field] = result.url;
			setPreview(result.url);
			toast.success('File uploaded');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to upload file');
		} finally {
			setUploading(false);
		}
	}

	function getUpdateStatusVariant(status: string): 'default' | 'secondary' | 'destructive' | 'outline' {
		switch (status) {
			case 'available': return 'default';
			case 'installed': return 'secondary';
			case 'failed': return 'destructive';
			default: return 'outline';
		}
	}
</script>

<svelte:head>
	<title>{pageTitle('Settings', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader title="Panel Settings" description="Configure global panel settings.">
		{#snippet actions()}
			{#if activeTab !== 'updates' && activeTab !== 'branding' && activeTab !== 'dns' && activeTab !== 'php' && activeTab !== 'ai'}
				<Button onclick={handleSave} disabled={saving}>
					<Save class="mr-2 h-4 w-4" />
					{saving ? 'Saving...' : 'Save Settings'}
				</Button>
			{/if}
		{/snippet}
	</PageHeader>

	{#if loading}
		<Skeleton class="h-96 w-full" />
	{:else}
		<Tabs.Root bind:value={activeTab}>
			<Tabs.List class="flex-wrap">
				<Tabs.Trigger value="general">General</Tabs.Trigger>
				<Tabs.Trigger value="email">Email</Tabs.Trigger>
				<Tabs.Trigger value="dns">DNS</Tabs.Trigger>
				<Tabs.Trigger value="ssl">Panel SSL</Tabs.Trigger>
				<Tabs.Trigger value="php">PHP</Tabs.Trigger>
				<Tabs.Trigger value="security">Security</Tabs.Trigger>
				<Tabs.Trigger value="backups">Backups</Tabs.Trigger>
				<AiSettingsTab part="trigger" />
				<Tabs.Trigger value="branding">Branding</Tabs.Trigger>
				<Tabs.Trigger value="updates">Updates</Tabs.Trigger>
			</Tabs.List>

			<!-- General -->
			<Tabs.Content value="general">
				<Card.Root>
					<Card.Header>
						<Card.Title>General Settings</Card.Title>
						<Card.Description>Core panel configuration</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-4">
						<div class="space-y-2">
							<Label for="hostname">Hostname</Label>
							<Input id="hostname" bind:value={general.hostname} placeholder="example.com" />
						</div>
						<div class="space-y-2">
							<Label for="panel-port">Fallback Port</Label>
							<Input
								id="panel-port"
								bind:value={general.panel_port}
								placeholder="3080"
								type="number"
							/>
							<p class="text-xs text-muted-foreground">
								The panel is served on port 443 (primary). This port is a fallback for direct access.
							</p>
						</div>
						<div class="space-y-2">
							<Label for="webmail-url">Webmail URL</Label>
							<Input
								id="webmail-url"
								bind:value={general.webmail_url}
								placeholder="https://webmail.your-domain.com"
							/>
						</div>
					</Card.Content>
				</Card.Root>
			</Tabs.Content>

			<!-- Email -->
			<Tabs.Content value="email">
				<Card.Root>
					<Card.Header>
						<Card.Title>Email Settings</Card.Title>
						<Card.Description>Default email configuration</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-4">
						<div class="space-y-2">
							<Label for="mail-quota">Default Mail Quota (MB)</Label>
							<Input
								id="mail-quota"
								bind:value={email.default_mail_quota_mb}
								placeholder="250"
								type="number"
							/>
						</div>
						<div class="flex items-center justify-between">
							<div>
								<Label>Rspamd Spam Filter</Label>
								<p class="text-sm text-muted-foreground">Enable spam filtering with Rspamd</p>
							</div>
							<Switch
								checked={email.rspamd_enabled === 'true'}
								onCheckedChange={(v) => (email.rspamd_enabled = v ? 'true' : 'false')}
							/>
						</div>
					</Card.Content>
				</Card.Root>
			</Tabs.Content>

			<!-- DNS / Cloudflare -->
			<Tabs.Content value="dns">
				<div class="space-y-6">
					<!-- Public address: only relevant behind NAT -->
					{#if publicIp?.behind_nat}
						<Card.Root>
							<Card.Header>
								<Card.Title class="flex items-center gap-2">
									<Network class="h-5 w-5" />
									Public Address
								</Card.Title>
								<Card.Description>
									This server's own address ({publicIp.server_ipv4}) is private, so DNS records
									point at your router's public address instead. Forward ports 80 and 443 (and
									53 if this server answers DNS for your domains) to {publicIp.server_ipv4}.
								</Card.Description>
							</Card.Header>
							<Card.Content class="space-y-4">
								<div class="flex flex-wrap items-center gap-2 text-sm">
									<span class="text-muted-foreground">DNS records use</span>
									<span class="font-mono font-medium">{publicIp.record_ipv4}</span>
									<Badge variant="secondary">
										{publicIp.override_ipv4 ? 'set by hand' : 'detected automatically'}
									</Badge>
								</div>
								<div class="space-y-2">
									<Label for="public-ip-override">Use a fixed address instead</Label>
									<div class="flex flex-wrap gap-2">
										<Input
											id="public-ip-override"
											class="max-w-xs font-mono"
											placeholder="e.g. 203.0.113.10"
											bind:value={publicIpOverride}
										/>
										<Button
											onclick={() => savePublicIp(publicIpOverride.trim() || null)}
											disabled={publicIpSaving || !publicIpOverride.trim()}
										>
											{#if publicIpSaving}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{/if}
											Save
										</Button>
										{#if publicIp.override_ipv4}
											<Button
												variant="outline"
												onclick={() => savePublicIp(null)}
												disabled={publicIpSaving}
											>
												Detect automatically
											</Button>
										{/if}
									</div>
									<p class="text-xs text-muted-foreground">
										The detected address is checked every 5 minutes, and records follow it when it
										changes.
									</p>
								</div>
								{#if publicIp.mail_addresses?.length}
									<div class="rounded-md border p-3 text-sm" data-testid="nat-mail-addresses">
										<p class="font-medium">
											Mail goes in and out on
											<span class="font-mono">{publicIp.mail_addresses.join(', ')}</span>
										</p>
										<p class="mt-1 text-muted-foreground">
											A public address configured on this server (Email → IP Pool) sends all
											outgoing mail and is the MX target of your domains, so mail does not use
											the router's address and port 25 does not need forwarding.
										</p>
									</div>
								{/if}
							</Card.Content>
						</Card.Root>
					{/if}

					<!-- Global Cloudflare Token -->
					<Card.Root>
						<Card.Header>
							<Card.Title class="flex items-center gap-2">
								<Key class="h-5 w-5" />
								Global Cloudflare Token
							</Card.Title>
							<Card.Description>
								Set a single API token to automatically link all new domains to Cloudflare
							</Card.Description>
						</Card.Header>
						<Card.Content class="space-y-4">
							{#if globalCfLoading}
								<div class="space-y-3">
									<Skeleton class="h-10 w-full" />
									<Skeleton class="h-10 w-48" />
								</div>
							{:else if globalCfConfig && globalCfConfig.cf_token_set}
								<!-- Token is set — show status and controls -->
								<div class="space-y-4">
									<!-- Status row -->
									<div class="flex flex-wrap items-center gap-3">
										<span class="text-sm font-medium">Status:</span>
										{#if globalCfConfig.verification_status === 'valid'}
											<Badge variant="default" class="gap-1 bg-emerald-600 hover:bg-emerald-600">
												<CheckCircle class="h-3 w-3" />
												Valid
											</Badge>
										{:else if globalCfConfig.verification_status === 'invalid'}
											<Badge variant="destructive" class="gap-1">
												<AlertTriangle class="h-3 w-3" />
												Invalid
											</Badge>
										{:else}
											<Badge variant="outline" class="gap-1 border-amber-500 text-amber-600">
												<AlertTriangle class="h-3 w-3" />
												Unverified
											</Badge>
										{/if}
										{#if globalCfConfig.last_verified_at}
											<span class="text-xs text-muted-foreground">
												Last verified: {new Date(globalCfConfig.last_verified_at).toLocaleString()}
											</span>
										{/if}
									</div>

									<!-- Account ID -->
									{#if globalCfConfig.cf_account_id}
										<div class="flex items-center gap-2 text-sm">
											<span class="font-medium">CF Account ID:</span>
											<code class="rounded bg-muted px-2 py-0.5 font-mono text-xs">
												{globalCfConfig.cf_account_id}
											</code>
										</div>
									{/if}

									<!-- Toggle switches -->
									<div class="space-y-3 rounded-lg border border-border p-4">
										<div class="flex items-center justify-between">
											<div>
												<p class="text-sm font-medium">Enabled</p>
												<p class="text-xs text-muted-foreground">Allow the global token to be used for domain operations</p>
											</div>
											<Switch
												checked={globalCfConfig.enabled}
												disabled={globalTokenUpdating}
												onCheckedChange={(v) => handleUpdateGlobalCf('enabled', v)}
											/>
										</div>
										<div class="flex items-center justify-between">
											<div>
												<p class="text-sm font-medium">Proxy Default</p>
												<p class="text-xs text-muted-foreground">New website records go through Cloudflare (orange cloud) so its firewall protects them; mail records stay DNS only</p>
											</div>
											<Switch
												checked={globalCfConfig.proxy_default}
												disabled={globalTokenUpdating}
												onCheckedChange={(v) => handleUpdateGlobalCf('proxy_default', v)}
											/>
										</div>
										<div class="flex items-center justify-between">
											<div>
												<p class="text-sm font-medium">Auto-setup on Create</p>
												<p class="text-xs text-muted-foreground">Automatically link new domains to Cloudflare when they are created</p>
											</div>
											<Switch
												checked={globalCfConfig.auto_setup_on_create}
												disabled={globalTokenUpdating}
												onCheckedChange={(v) => handleUpdateGlobalCf('auto_setup_on_create', v)}
											/>
										</div>
									</div>

									<!-- Action buttons -->
									<div class="flex flex-wrap gap-2">
										<Button variant="outline" size="sm" onclick={handleVerifyGlobalToken} disabled={globalTokenVerifying}>
											{#if globalTokenVerifying}
												<Loader2 class="mr-2 h-4 w-4 animate-spin" />
											{:else}
												<RefreshCw class="mr-2 h-4 w-4" />
											{/if}
											Verify Token
										</Button>
										<Button variant="destructive" size="sm" onclick={() => (showRemoveGlobalCf = true)}>
											<Trash2 class="mr-2 h-4 w-4" />
											Remove Token
										</Button>
									</div>

									<p class="text-xs text-muted-foreground">
										New domains will be automatically linked to Cloudflare when this is enabled with auto-setup.
									</p>
								</div>
							{:else}
								<!-- No token set — show input form -->
								<div class="space-y-3">
									<div class="space-y-2">
										<Label for="global-cf-token">Cloudflare API Token</Label>
										<Input
											id="global-cf-token"
											type="password"
											bind:value={globalTokenInput}
											placeholder="Enter your Cloudflare API token"
											disabled={globalTokenConnecting}
											onkeydown={(e) => { if (e.key === 'Enter') handleConnectGlobalToken(); }}
										/>
										<p class="text-xs text-muted-foreground">
											Create an API token at
											<a
												href="https://dash.cloudflare.com/profile/api-tokens"
												target="_blank"
												rel="noopener noreferrer"
												class="inline-flex items-center gap-1 font-medium text-primary underline underline-offset-4 hover:text-primary/80"
											>
												Cloudflare dashboard
												<ExternalLink class="h-3 w-3" />
											</a>
											with <strong>Zone &rarr; DNS &rarr; Edit</strong> permissions for all zones.
										</p>
									</div>
									<Button onclick={handleConnectGlobalToken} disabled={globalTokenConnecting || !globalTokenInput.trim()}>
										{#if globalTokenConnecting}
											<Loader2 class="mr-2 h-4 w-4 animate-spin" />
											Connecting...
										{:else}
											<Cloud class="mr-2 h-4 w-4" />
											Connect
										{/if}
									</Button>
								</div>
							{/if}
						</Card.Content>
					</Card.Root>

					<!-- Setup Guide -->
					<Card.Root>
						<Card.Header>
							<Card.Title class="flex items-center gap-2">
								<Cloud class="h-5 w-5" />
								Cloudflare DNS Sync Setup
							</Card.Title>
							<Card.Description>
								Connect your domains to Cloudflare for automatic DNS synchronization
							</Card.Description>
						</Card.Header>
						<Card.Content class="space-y-4">
							<div class="rounded-lg border border-border bg-muted/50 p-4">
								<h4 class="mb-3 font-medium">How to connect a domain to Cloudflare</h4>
								<ol class="list-inside list-decimal space-y-2 text-sm text-muted-foreground">
									<li>
										Log in to your
										<a
											href="https://dash.cloudflare.com/profile/api-tokens"
											target="_blank"
											rel="noopener noreferrer"
											class="inline-flex items-center gap-1 font-medium text-primary underline underline-offset-4 hover:text-primary/80"
										>
											Cloudflare dashboard
											<ExternalLink class="h-3 w-3" />
										</a>
										and go to <strong>API Tokens</strong>
									</li>
									<li>
										Click <strong>Create Token</strong> and choose <strong>Custom Token</strong>
									</li>
									<li>
										Set permissions to <strong>Zone &rarr; DNS &rarr; Edit</strong> and scope it to the specific zone (domain)
									</li>
									<li>Create the token and copy it</li>
									<li>
										In Solo, go to <strong>Domains</strong> &rarr; select your domain &rarr; <strong>DNS</strong> tab &rarr; <strong>Cloudflare DNS Sync</strong> section
									</li>
									<li>Paste the API token and click <strong>Connect</strong></li>
								</ol>
							</div>
						</Card.Content>
					</Card.Root>

					<!-- How It Works -->
					<Card.Root>
						<Card.Header>
							<Card.Title class="flex items-center gap-2">
								<Info class="h-5 w-5" />
								How It Works
							</Card.Title>
						</Card.Header>
						<Card.Content>
							<ul class="space-y-2 text-sm text-muted-foreground">
								<li class="flex items-start gap-2">
									<span class="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-primary"></span>
									When you create, update, or delete DNS records in Solo, they automatically sync to Cloudflare
								</li>
								<li class="flex items-start gap-2">
									<span class="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-primary"></span>
									You can enable Cloudflare proxy (orange cloud) per record from the DNS tab
								</li>
								<li class="flex items-start gap-2">
									<span class="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-primary"></span>
									Use the <strong>Sync Now</strong> button to manually push all records to Cloudflare
								</li>
								<li class="flex items-start gap-2">
									<span class="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-primary"></span>
									API tokens are encrypted at rest using AES-256-GCM
								</li>
							</ul>
						</Card.Content>
					</Card.Root>

					<!-- Per-Domain CF Status -->
					<Card.Root>
						<Card.Header>
							<div class="flex items-center justify-between">
								<div>
									<Card.Title class="flex items-center gap-2">
										<Globe class="h-5 w-5" />
										Domain Cloudflare Status
									</Card.Title>
									<Card.Description>
										Overview of Cloudflare sync status across all domains
									</Card.Description>
								</div>
								<Button variant="outline" size="sm" onclick={() => { dnsLoaded = false; loadDnsStatus(); }} disabled={dnsLoading}>
									<RefreshCw class="mr-2 h-4 w-4 {dnsLoading ? 'animate-spin' : ''}" />
									Refresh
								</Button>
							</div>
						</Card.Header>
						<Card.Content>
							{#if dnsLoading}
								<div class="space-y-3">
									{#each { length: 3 } as _, i (i)}
										<Skeleton class="h-12 w-full" />
									{/each}
								</div>
							{:else if domainCfStatuses.length === 0}
								<p class="py-6 text-center text-sm text-muted-foreground">
									No domains found. Add a domain first, then connect it to Cloudflare.
								</p>
							{:else}
								<Table.Root>
									<Table.Header>
										<Table.Row>
											<Table.Head>Domain</Table.Head>
											<Table.Head>Cloudflare</Table.Head>
											<Table.Head>Token Source</Table.Head>
											<Table.Head>Sync Status</Table.Head>
											<Table.Head>Last Synced</Table.Head>
										</Table.Row>
									</Table.Header>
									<Table.Body>
										{#each domainCfStatuses as { domain, cfConfig } (domain.id)}
											<Table.Row>
												<Table.Cell class="font-medium">
													<a
														href="/domains/{domain.id}"
														class="text-primary underline-offset-4 hover:underline"
													>
														{domain.domain}
													</a>
												</Table.Cell>
												<Table.Cell>
													{#if cfConfig && cfConfig.cf_token_set}
														<Badge variant="default" class="gap-1">
															<Cloud class="h-3 w-3" />
															Connected
														</Badge>
													{:else}
														<Badge variant="outline" class="gap-1 text-muted-foreground">
															<CloudOff class="h-3 w-3" />
															Not connected
														</Badge>
													{/if}
												</Table.Cell>
												<Table.Cell>
													{#if cfConfig && cfConfig.cf_token_set}
														{#if cfConfig.token_source === 'global'}
															<Badge variant="secondary" class="gap-1 bg-blue-100 text-blue-700 hover:bg-blue-100 dark:bg-blue-950 dark:text-blue-300 dark:hover:bg-blue-950">
																<Globe class="h-3 w-3" />
																Global
															</Badge>
														{:else}
															<Badge variant="outline" class="gap-1">
																Per-Domain
															</Badge>
														{/if}
													{:else}
														<span class="text-sm text-muted-foreground">--</span>
													{/if}
												</Table.Cell>
												<Table.Cell>
													{#if cfConfig}
														{@const status = cfConfig.sync_status}
														{#if status === 'success'}
															<Badge variant="secondary" class="gap-1">
																<CheckCircle class="h-3 w-3" />
																Synced
															</Badge>
														{:else if status === 'error'}
															<Badge variant="destructive" class="gap-1">
																<AlertTriangle class="h-3 w-3" />
																Error
															</Badge>
														{:else if status === 'syncing'}
															<Badge variant="default" class="gap-1">
																<RefreshCw class="h-3 w-3 animate-spin" />
																Syncing
															</Badge>
														{:else}
															<span class="text-sm text-muted-foreground">Idle</span>
														{/if}
													{:else}
														<span class="text-sm text-muted-foreground">--</span>
													{/if}
												</Table.Cell>
												<Table.Cell class="text-sm text-muted-foreground">
													{#if cfConfig?.last_sync_at}
														{new Date(cfConfig.last_sync_at).toLocaleString()}
													{:else}
														--
													{/if}
												</Table.Cell>
											</Table.Row>
										{/each}
									</Table.Body>
								</Table.Root>
							{/if}
						</Card.Content>
					</Card.Root>
				</div>
			</Tabs.Content>

			<!-- Panel SSL -->
			<Tabs.Content value="ssl">
				<Card.Root>
					<Card.Header>
						<Card.Title>Panel SSL Certificate</Card.Title>
						<Card.Description>Manage the SSL certificate for the panel hostname and webmail.</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-4">
						{#if panelSslLoading}
							<Skeleton class="h-20 w-full" />
						{:else if panelSslStatus}
							<div class="space-y-3">
								<div class="flex items-center gap-2">
									<span class="text-sm text-muted-foreground">Hostname:</span>
									<span class="font-medium">{panelSslStatus.hostname || 'Not set'}</span>
								</div>
								<div class="flex items-center gap-2">
									{#if panelSslStatus.has_ssl}
										<ShieldCheck class="h-5 w-5 text-green-500" />
										<span class="text-sm text-green-500 font-medium">SSL Active</span>
									{:else}
										<ShieldAlert class="h-5 w-5 text-yellow-500" />
										<span class="text-sm text-yellow-500 font-medium">No SSL certificate (using self-signed)</span>
									{/if}
								</div>
								{#if panelSslStatus.expires}
									<div class="flex items-center gap-2">
										<span class="text-sm text-muted-foreground">Expires:</span>
										<span class="text-sm">{panelSslStatus.expires}</span>
									</div>
								{/if}
							</div>
							<Button
								onclick={provisionPanelSsl}
								disabled={panelSslProvisioning || !panelSslStatus.hostname}
								class="mt-4"
							>
								{#if panelSslProvisioning}
									<Loader2 class="mr-2 h-4 w-4 animate-spin" />
									Provisioning...
								{:else}
									<Shield class="mr-2 h-4 w-4" />
									{panelSslStatus.has_ssl ? 'Renew Certificate' : 'Provision SSL Certificate'}
								{/if}
							</Button>
						{:else}
							<p class="text-sm text-muted-foreground">Could not load SSL status.</p>
						{/if}
					</Card.Content>
				</Card.Root>
			</Tabs.Content>

			<!-- PHP -->
			<Tabs.Content value="php">
				<Card.Root>
					<Card.Header>
						<Card.Title>PHP Version Manager</Card.Title>
						<Card.Description>Install, remove, and configure PHP versions on your server</Card.Description>
					</Card.Header>
					<Card.Content>
						{#if phpLoading && !phpLoaded}
							<div class="space-y-3">
								{#each [1, 2, 3, 4] as _}
									<Skeleton class="h-16 w-full" />
								{/each}
							</div>
						{:else}
							<div class="space-y-3">
								{#each phpVersions as ver (ver.version)}
									<div class="flex items-center justify-between rounded-lg border p-4">
										<div class="flex items-center gap-3">
											<div class="flex h-10 w-10 items-center justify-center rounded-lg {ver.installed ? 'bg-primary/10' : 'bg-muted'}">
												<Package class="h-5 w-5 {ver.installed ? 'text-primary' : 'text-muted-foreground'}" />
											</div>
											<div>
												<div class="flex items-center gap-2">
													<span class="font-semibold">PHP {ver.version}</span>
													{#if ver.is_default}
														<Badge variant="default" class="text-xs">Default</Badge>
													{/if}
													{#if ver.installed && ver.active}
														<Badge variant="outline" class="text-xs text-green-600 border-green-300">Active</Badge>
													{:else if ver.installed && !ver.active}
														<Badge variant="outline" class="text-xs text-yellow-600 border-yellow-300">Stopped</Badge>
													{/if}
												</div>
												<p class="text-xs text-muted-foreground mt-0.5">
													{#if ver.installed}
														Installed — FPM {ver.active ? 'running' : 'stopped'}
													{:else}
														Not installed — available from ondrej/php PPA
													{/if}
												</p>
											</div>
										</div>
										<div class="flex items-center gap-2">
											{#if ver.installed}
												{#if !ver.is_default}
													<Button
														variant="outline"
														size="sm"
														onclick={() => handleSetDefaultPhp(ver.version)}
														disabled={phpSettingDefault !== null}
													>
														{#if phpSettingDefault === ver.version}
															<Loader2 class="h-3.5 w-3.5 animate-spin mr-1" />
														{/if}
														Set Default
													</Button>
													<Button
														variant="outline"
														size="sm"
														class="text-destructive hover:text-destructive"
														onclick={() => handleUninstallPhp(ver.version)}
														disabled={phpUninstalling !== null}
													>
														{#if phpUninstalling === ver.version}
															<Loader2 class="h-3.5 w-3.5 animate-spin mr-1" />
															Removing...
														{:else}
															<Trash2 class="h-3.5 w-3.5 mr-1" />
															Remove
														{/if}
													</Button>
												{:else}
													<span class="text-xs text-muted-foreground">Default version</span>
												{/if}
											{:else}
												<Button
													variant="default"
													size="sm"
													onclick={() => handleInstallPhp(ver.version)}
													disabled={phpInstalling !== null}
												>
													{#if phpInstalling === ver.version}
														<Loader2 class="h-3.5 w-3.5 animate-spin mr-1" />
														Installing...
													{:else}
														<Download class="h-3.5 w-3.5 mr-1" />
														Install
													{/if}
												</Button>
											{/if}
										</div>
									</div>
								{/each}
							</div>

							{#if phpInstalling}
								<div class="mt-4 rounded-lg border border-blue-200 bg-blue-50 dark:border-blue-800 dark:bg-blue-950/30 p-3">
									<div class="flex items-center gap-2 text-sm text-blue-700 dark:text-blue-300">
										<Loader2 class="h-4 w-4 animate-spin" />
										<span>Installing PHP {phpInstalling} with extensions... This may take a minute.</span>
									</div>
								</div>
							{/if}

							{#if phpUninstalling}
								<div class="mt-4 rounded-lg border border-red-200 bg-red-50 dark:border-red-800 dark:bg-red-950/30 p-3">
									<div class="flex items-center gap-2 text-sm text-red-700 dark:text-red-300">
										<Loader2 class="h-4 w-4 animate-spin" />
										<span>Removing PHP {phpUninstalling}...</span>
									</div>
								</div>
							{/if}

							<p class="mt-4 text-xs text-muted-foreground">
								PHP versions are installed from the <code class="text-xs">ondrej/php</code> PPA with common extensions (fpm, cli, mysql, pgsql, curl, gd, mbstring, xml, zip, bcmath, intl, redis, imagick, and more).
								The default version is used for CLI commands and new domain FPM pools.
							</p>
						{/if}
					</Card.Content>
				</Card.Root>
			</Tabs.Content>

			<!-- Security -->
			<Tabs.Content value="security">
				<div class="space-y-6">
					<Card.Root>
						<Card.Header>
							<Card.Title>Security Settings</Card.Title>
							<Card.Description>Authentication and session security</Card.Description>
						</Card.Header>
						<Card.Content class="space-y-4">
							<div class="space-y-2">
								<Label for="session-timeout">Idle sign-out (minutes)</Label>
								<Input
									id="session-timeout"
									bind:value={security.session_timeout_minutes}
									placeholder="0"
									type="number"
									min="0"
									max="10080"
								/>
								<p class="text-sm text-muted-foreground">
									Sign a browser session out after this many minutes without activity. 0 = off;
									otherwise 5 to 10080 (one week). Applies to sessions that are already open. MCP
									connectors and API keys are not affected.
								</p>
							</div>
							<div class="space-y-2">
								<Label for="min-password">Minimum Password Length</Label>
								<Input
									id="min-password"
									bind:value={security.min_password_length}
									placeholder="8"
									type="number"
								/>
							</div>
							<div class="flex items-start justify-between gap-4">
								<div class="min-w-0">
									<Label>Enforce 2FA</Label>
									<p class="text-sm text-muted-foreground">
										Every sign-in needs a code from an authenticator app. An account without 2FA is
										sent to set it up before it can use the panel. Lost the phone? Run
										<code class="rounded bg-muted px-1 text-xs">sudo /opt/amira-solo/bin/amira-solo reset-2fa</code> on the
										server.
									</p>
								</div>
								<Switch
									checked={security.enforce_2fa === 'true' || security.enforce_2fa === 'everyone'}
									disabled={!ownTotpEnabled && security.enforce_2fa !== 'true'}
									onCheckedChange={(v) => (security.enforce_2fa = v ? 'true' : 'false')}
								/>
							</div>
							{#if !ownTotpEnabled}
								<Alert.Root>
									<ShieldAlert class="h-4 w-4" />
									<Alert.Title>Set up 2FA on your own account first</Alert.Title>
									<Alert.Description>
										Enforcement can only be turned on once your account uses two-factor sign-in.
										<a href="/2fa-setup?redirect=%2Fadmin%2Fsettings" class="font-medium underline"
											>Set it up now</a
										>.
									</Alert.Description>
								</Alert.Root>
							{/if}
						</Card.Content>
					</Card.Root>

					<BotCheckCard />

					<!-- Admin IP allowlist -->
					<Card.Root>
						<Card.Header>
							<Card.Title class="flex items-center gap-2">
								<Network class="h-5 w-5" />
								Admin IP Allowlist
								{#if ipAllowlist.length === 0}
									<Badge variant="secondary">Disabled</Badge>
								{:else}
									<Badge variant="default">Enforced</Badge>
								{/if}
							</Card.Title>
							<Card.Description>
								Restrict the administrator account to specific addresses: sign-in, the panel,
								MCP and the terminal. Leave the list empty to allow any address.
							</Card.Description>
						</Card.Header>
						<Card.Content class="space-y-4">
							<Alert.Root variant="destructive">
								<AlertTriangle class="h-4 w-4" />
								<Alert.Title>This locks the administrator to these addresses</Alert.Title>
								<Alert.Description>
									While the list is non-empty, the administrator cannot sign in or use the panel
									from an address outside it (403) — including you. Loopback (the server itself,
									an SSH tunnel) is always allowed. Add your current address before saving. If you
									are locked out, clear the list on the server:
									<code class="font-mono"
										>sudo -u postgres psql amira_solo -c "UPDATE panel_settings SET value = '[]' WHERE key =
										'admin_allowed_ips'"</code
									>.
								</Alert.Description>
							</Alert.Root>

							{#if ipAllowlist.length > 0}
								<div class="flex flex-wrap gap-2">
									{#each ipAllowlist as entry (entry)}
										<Badge variant="secondary" class="gap-1 py-1 pr-1 pl-2.5 font-mono text-xs">
											{entry}
											<button
												type="button"
												class="rounded-sm p-0.5 hover:bg-muted-foreground/20 disabled:opacity-50"
												onclick={() => removeIpFromAllowlist(entry)}
												disabled={savingAllowlist}
												aria-label="Remove {entry}"
											>
												<X class="h-3 w-3" />
											</button>
										</Badge>
									{/each}
								</div>
							{:else}
								<p class="text-sm text-muted-foreground">
									No entries — the admin API accepts requests from any address.
								</p>
							{/if}

							<div class="space-y-2">
								<Label for="new-admin-ip">Add address or CIDR range</Label>
								<div class="flex gap-2">
									<Input
										id="new-admin-ip"
										bind:value={newIp}
										placeholder="203.0.113.9 or 10.0.0.0/8"
										class="font-mono"
										disabled={savingAllowlist}
										onkeydown={(e: KeyboardEvent) => {
											if (e.key === 'Enter') {
												e.preventDefault();
												addIpToAllowlist();
											}
										}}
									/>
									<Button
										variant="outline"
										onclick={addIpToAllowlist}
										disabled={savingAllowlist || !newIp.trim()}
									>
										<Plus class="mr-2 h-4 w-4" />
										Add
									</Button>
								</div>
								<p class="text-xs text-muted-foreground">
									IPv4 or IPv6 addresses, or CIDR ranges such as
									<code class="rounded bg-muted px-1 font-mono">203.0.113.0/24</code>.
								</p>
							</div>

							<div class="flex items-start justify-between gap-4 rounded-md border p-3">
								<div class="space-y-1">
									<Label for="allowlist-covers-keys">Also apply to AI connectors</Label>
									<p class="text-xs text-muted-foreground">
										Off by default: AI connectors (Claude, ChatGPT) call from their provider's
										addresses, which are not on your list. The administrator's API keys
										are always restricted.
									</p>
								</div>
								<Switch
									id="allowlist-covers-keys"
									bind:checked={allowlistCoversKeys}
									disabled={savingAllowlist}
								/>
							</div>

							{#if allowlistError}
								<Alert.Root variant="destructive">
									<AlertTriangle class="h-4 w-4" />
									<Alert.Title>Allowlist not saved</Alert.Title>
									<Alert.Description class="space-y-3">
										<p>{allowlistError}</p>
										{#if lockoutIp}
											<Button
												variant="outline"
												size="sm"
												onclick={() => saveIpAllowlist(lockoutIp ?? undefined)}
												disabled={savingAllowlist}
											>
												{#if savingAllowlist}
													<Loader2 class="mr-2 h-4 w-4 animate-spin" />
												{:else}
													<Plus class="mr-2 h-4 w-4" />
												{/if}
												Add my IP ({lockoutIp}) and save
											</Button>
										{/if}
									</Alert.Description>
								</Alert.Root>
							{/if}
						</Card.Content>
						<Card.Footer>
							<Button onclick={() => saveIpAllowlist()} disabled={savingAllowlist}>
								{#if savingAllowlist}
									<Loader2 class="mr-2 h-4 w-4 animate-spin" />
								{:else}
									<Save class="mr-2 h-4 w-4" />
								{/if}
								{savingAllowlist ? 'Saving...' : 'Save IP Allowlist'}
							</Button>
						</Card.Footer>
					</Card.Root>
				</div>
			</Tabs.Content>

			<!-- Backups -->
			<Tabs.Content value="backups">
				<Card.Root>
					<Card.Header>
						<Card.Title>Backup Settings</Card.Title>
						<Card.Description>Default backup configuration</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-4">
						<div class="space-y-2">
							<Label for="retention-days">Default Retention (days)</Label>
							<Input
								id="retention-days"
								bind:value={backups.default_retention_days}
								placeholder="7"
								type="number"
							/>
						</div>
						<div class="space-y-2">
							<Label>Default Backup Schedule</Label>
							<Select.Root
								type="single"
								value={backups.backup_schedule_default ?? 'daily'}
								onValueChange={(v) => (backups.backup_schedule_default = v)}
							>
								<Select.Trigger>
									{backups.backup_schedule_default ?? 'daily'}
								</Select.Trigger>
								<Select.Content>
									<Select.Item value="hourly" label="Hourly">Hourly</Select.Item>
									<Select.Item value="daily" label="Daily">Daily</Select.Item>
									<Select.Item value="weekly" label="Weekly">Weekly</Select.Item>
									<Select.Item value="monthly" label="Monthly">Monthly</Select.Item>
								</Select.Content>
							</Select.Root>
						</div>
					</Card.Content>
				</Card.Root>
			</Tabs.Content>

			<!-- AI Assistant (Solo Full only) -->
			<AiSettingsTab part="content" active={activeTab === 'ai'} />

			<!-- Branding -->
			<Tabs.Content value="branding">
				<div class="space-y-6">
					<Card.Root>
						<Card.Header>
							<Card.Title>Panel Branding</Card.Title>
							<Card.Description>Customize the panel appearance and branding</Card.Description>
						</Card.Header>
						<Card.Content class="space-y-4">
							<div class="space-y-2">
								<Label for="panel-name">Panel Name</Label>
								<Input
									id="panel-name"
									bind:value={brandingForm.panel_name}
									placeholder="Amira Solo"
								/>
							</div>
							<div class="space-y-2">
								<Label for="panel-description">Panel Description</Label>
								<Input
									id="panel-description"
									bind:value={brandingForm.panel_description}
									placeholder="Web Hosting Control Panel"
								/>
							</div>
							<div class="space-y-2">
								<Label for="primary-color">Primary Color</Label>
								<div class="flex items-center gap-3">
									<input
										id="primary-color"
										type="color"
										value={brandingForm.primary_color || '#000000'}
										oninput={(e) => (brandingForm.primary_color = (e.target as HTMLInputElement).value)}
										class="h-10 w-14 cursor-pointer rounded border border-input bg-background"
									/>
									<Input
										bind:value={brandingForm.primary_color}
										placeholder="#3b82f6"
										class="max-w-[200px]"
									/>
								</div>
							</div>
							<div class="space-y-2">
								<Label for="footer-text">Footer Text</Label>
								<Input
									id="footer-text"
									bind:value={brandingForm.footer_text}
									placeholder="Amira Solo - AmiraTech"
								/>
							</div>
							<div class="space-y-2">
								<Label for="custom-css">Custom CSS</Label>
								<Textarea
									id="custom-css"
									bind:value={brandingForm.custom_css}
									placeholder="/* Custom CSS styles */"
									rows={6}
									class="font-mono text-sm"
								/>
								<p class="text-xs text-muted-foreground">
									Custom CSS will be injected into every page. Use with caution.
								</p>
							</div>
						</Card.Content>
					</Card.Root>

					<Card.Root>
						<Card.Header>
							<Card.Title>Logo & Images</Card.Title>
							<Card.Description>Upload custom branding images</Card.Description>
						</Card.Header>
						<Card.Content class="space-y-6">
							<!-- Logo Upload -->
							<div class="space-y-2">
								<Label>Logo</Label>
								<div class="flex items-center gap-4">
									{#if logoPreview}
										<div class="flex h-16 w-16 items-center justify-center overflow-hidden rounded-lg border border-border bg-muted">
											<img src={logoPreview} alt="Logo preview" class="h-full w-full object-contain" />
										</div>
									{:else}
										<div class="flex h-16 w-16 items-center justify-center rounded-lg border border-dashed border-border bg-muted">
											<Upload class="h-6 w-6 text-muted-foreground" />
										</div>
									{/if}
									<div>
										<Button
											variant="outline"
											size="sm"
											onclick={() => document.getElementById('logo-upload')?.click()}
											disabled={uploadingLogo}
										>
											{uploadingLogo ? 'Uploading...' : 'Upload Logo'}
										</Button>
										<input
											id="logo-upload"
											type="file"
											accept="image/*"
											class="hidden"
											onchange={(e) => handleFileUpload(e, 'logo_url', (url) => (logoPreview = url), (v) => (uploadingLogo = v))}
										/>
										<p class="mt-1 text-xs text-muted-foreground">Recommended: 200x200px, PNG or SVG</p>
									</div>
								</div>
							</div>

							<!-- Favicon Upload -->
							<div class="space-y-2">
								<Label>Favicon</Label>
								<div class="flex items-center gap-4">
									{#if faviconPreview}
										<div class="flex h-10 w-10 items-center justify-center overflow-hidden rounded border border-border bg-muted">
											<img src={faviconPreview} alt="Favicon preview" class="h-full w-full object-contain" />
										</div>
									{:else}
										<div class="flex h-10 w-10 items-center justify-center rounded border border-dashed border-border bg-muted">
											<Upload class="h-4 w-4 text-muted-foreground" />
										</div>
									{/if}
									<div>
										<Button
											variant="outline"
											size="sm"
											onclick={() => document.getElementById('favicon-upload')?.click()}
											disabled={uploadingFavicon}
										>
											{uploadingFavicon ? 'Uploading...' : 'Upload Favicon'}
										</Button>
										<input
											id="favicon-upload"
											type="file"
											accept="image/*,.ico"
											class="hidden"
											onchange={(e) => handleFileUpload(e, 'favicon_url', (url) => (faviconPreview = url), (v) => (uploadingFavicon = v))}
										/>
										<p class="mt-1 text-xs text-muted-foreground">Recommended: 32x32px, ICO or PNG</p>
									</div>
								</div>
							</div>

							<!-- Login Background Upload -->
							<div class="space-y-2">
								<Label>Login Background</Label>
								<div class="flex items-start gap-4">
									{#if loginBgPreview}
										<div class="flex h-20 w-32 items-center justify-center overflow-hidden rounded-lg border border-border bg-muted">
											<img src={loginBgPreview} alt="Login background preview" class="h-full w-full object-cover" />
										</div>
									{:else}
										<div class="flex h-20 w-32 items-center justify-center rounded-lg border border-dashed border-border bg-muted">
											<Upload class="h-6 w-6 text-muted-foreground" />
										</div>
									{/if}
									<div>
										<Button
											variant="outline"
											size="sm"
											onclick={() => document.getElementById('loginbg-upload')?.click()}
											disabled={uploadingLoginBg}
										>
											{uploadingLoginBg ? 'Uploading...' : 'Upload Background'}
										</Button>
										<input
											id="loginbg-upload"
											type="file"
											accept="image/*"
											class="hidden"
											onchange={(e) => handleFileUpload(e, 'login_background_url', (url) => (loginBgPreview = url), (v) => (uploadingLoginBg = v))}
										/>
										<p class="mt-1 text-xs text-muted-foreground">Recommended: 1920x1080px, JPG or PNG</p>
									</div>
								</div>
							</div>
						</Card.Content>
						<Card.Footer>
							<Button onclick={handleSaveBranding} disabled={saving}>
								<Save class="mr-2 h-4 w-4" />
								{saving ? 'Saving...' : 'Save Branding'}
							</Button>
						</Card.Footer>
					</Card.Root>
				</div>
			</Tabs.Content>

			<!-- Updates -->
			<Tabs.Content value="updates">
				<div class="space-y-6">
					<!-- Current Version -->
					<Card.Root>
						<Card.Header>
							<div class="flex items-center justify-between">
								<div>
									<Card.Title class="flex items-center gap-2">
										<Package class="h-5 w-5" />
										Current Version
									</Card.Title>
									<Card.Description>Panel version and update status</Card.Description>
								</div>
								<Button onclick={handleCheckUpdates} disabled={checking}>
									<RefreshCw class="mr-2 h-4 w-4 {checking ? 'animate-spin' : ''}" />
									{checking ? 'Checking...' : 'Check for Updates'}
								</Button>
							</div>
						</Card.Header>
						<Card.Content>
							{#if updatesLoading}
								<div class="space-y-3">
									<Skeleton class="h-6 w-48" />
									<Skeleton class="h-4 w-64" />
								</div>
							{:else if currentVersion}
								<div class="flex items-center gap-4">
									<div class="flex h-12 w-12 items-center justify-center rounded-lg bg-primary/10">
										<CheckCircle class="h-6 w-6 text-primary" />
									</div>
									<div>
										<p class="text-lg font-semibold">v{currentVersion.version}</p>
										<div class="flex items-center gap-3 text-sm text-muted-foreground">
											{#if currentVersion.build_date}
												<span>Built: {new Date(currentVersion.build_date).toLocaleDateString()}</span>
											{/if}
											{#if currentVersion.rust_version}
												<span class="font-mono text-xs">{currentVersion.rust_version}</span>
											{/if}
										</div>
									</div>
								</div>
							{:else}
								<p class="text-sm text-muted-foreground">Version information unavailable</p>
							{/if}
						</Card.Content>
					</Card.Root>

					<!-- Available Updates -->
					<Card.Root>
						<Card.Header>
							<Card.Title>Available Updates</Card.Title>
							<Card.Description>Detected updates and release history</Card.Description>
						</Card.Header>
						<Card.Content>
							{#if updatesLoading}
								<div class="space-y-3">
									{#each { length: 3 } as _}
										<Skeleton class="h-12 w-full" />
									{/each}
								</div>
							{:else if updates.length === 0}
								<div class="flex flex-col items-center justify-center py-8 text-center">
									<CheckCircle class="mb-3 h-10 w-10 text-emerald-500" />
									<p class="font-medium">Panel is up to date</p>
									<p class="mt-1 text-sm text-muted-foreground">No updates available at this time</p>
								</div>
							{:else}
								<Table.Root>
									<Table.Header>
										<Table.Row>
											<Table.Head>Version</Table.Head>
											<Table.Head>Release Notes</Table.Head>
											<Table.Head>Date</Table.Head>
											<Table.Head>Status</Table.Head>
										</Table.Row>
									</Table.Header>
									<Table.Body>
										{#each updates as update (update.version)}
											<Table.Row>
												<Table.Cell class="font-mono font-medium">
													v{update.version}
												</Table.Cell>
												<Table.Cell class="max-w-[400px] truncate text-sm text-muted-foreground">
													{update.release_notes ?? 'No release notes'}
												</Table.Cell>
												<Table.Cell class="text-sm">
													{update.released_at ? new Date(update.released_at).toLocaleDateString() : '-'}
												</Table.Cell>
												<Table.Cell>
													<Badge variant={getUpdateStatusVariant(update.status)}>
														{update.status}
													</Badge>
												</Table.Cell>
											</Table.Row>
										{/each}
									</Table.Body>
								</Table.Root>
							{/if}
						</Card.Content>
					</Card.Root>
				</div>
			</Tabs.Content>
		</Tabs.Root>
	{/if}
</div>

<ConfirmDialog
	bind:open={showRemoveGlobalCf}
	title="Remove Global Cloudflare Token?"
	description="This will remove the global API token. Domains using the global token will lose their Cloudflare connection. Per-domain tokens will not be affected."
	confirmLabel="Remove Token"
	onConfirm={handleRemoveGlobalCf}
/>
