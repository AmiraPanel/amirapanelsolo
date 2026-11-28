<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		Link2Off,
		Loader2,
		Globe,
		Save,
		Shield,
		FileImage,
		LinkIcon
	} from '@lucide/svelte';
	import { domainsApi } from '$lib/api/domains';
	import { hotlinkApi } from '$lib/api/hotlink';
	import type { Domain, HotlinkProtection, UpdateHotlinkRequest } from '$lib/types';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Switch } from '$lib/components/ui/switch';
	import { Checkbox } from '$lib/components/ui/checkbox';
	import { Textarea } from '$lib/components/ui/textarea';
	import * as Card from '$lib/components/ui/card';
	import * as Select from '$lib/components/ui/select';

	// ── State ──────────────────────────────────────────────────────────
	let domains: Domain[] = $state([]);
	let selectedDomainId = $state('');
	let loading = $state(true);
	let dataLoading = $state(false);
	let saving = $state(false);

	// Hotlink protection config
	let isEnabled = $state(false);
	let protectedExtensions = $state('');
	let allowedDomainsText = $state('');
	let allowEmptyReferrer = $state(false);
	let redirectUrl = $state('');

	// Original values for change detection
	let originalConfig: HotlinkProtection | null = $state(null);

	// Common file extensions
	const extensionOptions = [
		{ ext: 'jpg', label: 'JPG' },
		{ ext: 'jpeg', label: 'JPEG' },
		{ ext: 'png', label: 'PNG' },
		{ ext: 'gif', label: 'GIF' },
		{ ext: 'webp', label: 'WebP' },
		{ ext: 'svg', label: 'SVG' }
	];

	// ── Derived ────────────────────────────────────────────────────────
	let selectedDomain = $derived(domains.find((d) => d.id === selectedDomainId));

	let currentExtensions = $derived.by(() => {
		const exts = protectedExtensions.split(',').map((e) => e.trim().toLowerCase()).filter(Boolean);
		return new Set(exts);
	});

	let hasChanges = $derived.by(() => {
		if (!originalConfig) return true;
		if (isEnabled !== originalConfig.is_enabled) return true;
		if (protectedExtensions !== originalConfig.protected_extensions) return true;
		const originalAllowed = (originalConfig.allowed_domains ?? []).join('\n');
		if (allowedDomainsText !== originalAllowed) return true;
		if (allowEmptyReferrer !== originalConfig.allow_empty_referrer) return true;
		if (redirectUrl !== (originalConfig.redirect_url ?? '')) return true;
		return false;
	});

	// ── Data loading ───────────────────────────────────────────────────
	async function loadDomains() {
		loading = true;
		try {
			domains = await domainsApi.listMine();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load domains');
		} finally {
			loading = false;
		}
	}

	async function loadHotlinkConfig() {
		if (!selectedDomainId) return;
		dataLoading = true;
		try {
			const config = await hotlinkApi.get(selectedDomainId);
			originalConfig = config;
			isEnabled = config.is_enabled;
			protectedExtensions = config.protected_extensions ?? '';
			allowedDomainsText = (config.allowed_domains ?? []).join('\n');
			allowEmptyReferrer = config.allow_empty_referrer;
			redirectUrl = config.redirect_url ?? '';
		} catch (err) {
			// If 404, it means no config exists yet — set defaults
			originalConfig = null;
			isEnabled = false;
			protectedExtensions = 'jpg,jpeg,png,gif,webp,svg';
			allowedDomainsText = '';
			allowEmptyReferrer = false;
			redirectUrl = '';
		} finally {
			dataLoading = false;
		}
	}

	function handleDomainChange(domainId: string) {
		selectedDomainId = domainId;
		originalConfig = null;
		loadHotlinkConfig();
	}

	onMount(() => {
		loadDomains();
	});

	// ── Extension toggle ───────────────────────────────────────────────
	function toggleExtension(ext: string, checked: boolean) {
		const exts = new Set(currentExtensions);
		if (checked) {
			exts.add(ext);
		} else {
			exts.delete(ext);
		}
		protectedExtensions = Array.from(exts).join(',');
	}

	// ── Save ───────────────────────────────────────────────────────────
	async function handleSave() {
		if (!selectedDomainId) return;

		saving = true;
		try {
			const allowedDomains = allowedDomainsText
				.split('\n')
				.map((d) => d.trim())
				.filter(Boolean);

			const request: UpdateHotlinkRequest = {
				is_enabled: isEnabled,
				protected_extensions: protectedExtensions.trim(),
				allowed_domains: allowedDomains,
				allow_empty_referrer: allowEmptyReferrer,
				redirect_url: redirectUrl.trim() || null
			};

			const updated = await hotlinkApi.update(selectedDomainId, request);
			originalConfig = updated;
			toast.success('Hotlink protection settings saved successfully');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to save settings');
		} finally {
			saving = false;
		}
	}
</script>

<svelte:head>
	<title>Hotlink Protection - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<!-- Header -->
	<PageHeader
		title="Hotlink Protection"
		description="Prevent other sites from embedding your images and files."
	/>

	{#if loading}
		<Skeleton class="h-10 w-64" />
		<Skeleton class="h-96 w-full" />
	{:else}
		<!-- Domain selector -->
		<Card.Root>
			<Card.Content>
				<div class="flex items-center gap-4">
					<Label class="whitespace-nowrap font-medium">Domain</Label>
					<Select.Root
						type="single"
						value={selectedDomainId}
						onValueChange={handleDomainChange}
					>
						<Select.Trigger class="w-full max-w-sm">
							{selectedDomain?.domain ?? 'Select a domain'}
						</Select.Trigger>
						<Select.Content>
							{#each domains as d (d.id)}
								<Select.Item value={d.id}>{d.domain}</Select.Item>
							{:else}
								<div class="px-2 py-1.5 text-sm text-muted-foreground">No domains yet</div>
							{/each}
						</Select.Content>
					</Select.Root>
				</div>
			</Card.Content>
		</Card.Root>

		{#if domains.length === 0}
			<EmptyState
				icon={Globe}
				title="No domains yet"
				description="Add a domain first, then come back here."
			>
				{#snippet actions()}
					<Button href="/domains">Add a domain</Button>
				{/snippet}
			</EmptyState>
		{:else if !selectedDomainId}
			<EmptyState
				icon={Globe}
				title="Select a domain"
				description="Choose a domain above to configure hotlink protection."
			/>
		{:else if dataLoading}
			<Skeleton class="h-96 w-full" />
		{:else}
			<!-- Hotlink protection settings -->
			<Card.Root>
				<Card.Header>
					<div class="flex items-center gap-3">
						<div class="rounded-lg bg-primary/10 p-2">
							<Shield class="h-5 w-5 text-primary" />
						</div>
						<div>
							<Card.Title>Protection Settings</Card.Title>
							<Card.Description>
								Configure hotlink protection for <span class="font-medium">{selectedDomain?.domain}</span>.
							</Card.Description>
						</div>
					</div>
				</Card.Header>
				<Card.Content class="space-y-6">
					<!-- Enable toggle -->
					<div class="flex items-center justify-between gap-4 rounded-lg border p-4">
						<div class="space-y-0.5">
							<Label for="hotlink-enabled" class="text-base font-medium">Enable Hotlink Protection</Label>
							<p class="text-sm text-muted-foreground">
								Block other websites from directly linking to your files.
							</p>
						</div>
						<Switch
							id="hotlink-enabled"
							bind:checked={isEnabled}
							disabled={saving}
						/>
					</div>

					<!-- Protected file extensions -->
					<div class="space-y-3">
						<div>
							<Label class="text-base font-medium">Protected File Extensions</Label>
							<p class="text-sm text-muted-foreground">
								Select the file types to protect from hotlinking.
							</p>
						</div>
						<div class="flex flex-wrap gap-4">
							{#each extensionOptions as opt (opt.ext)}
								<label class="flex items-center gap-2 cursor-pointer">
									<Checkbox
										checked={currentExtensions.has(opt.ext)}
										onCheckedChange={(checked) => toggleExtension(opt.ext, checked === true)}
										disabled={saving}
									/>
									<span class="text-sm font-medium">.{opt.label}</span>
								</label>
							{/each}
						</div>
						<div class="space-y-2">
							<Label for="extensions-raw" class="text-sm text-muted-foreground">
								Or edit extensions directly (comma-separated)
							</Label>
							<Input
								id="extensions-raw"
								placeholder="jpg,jpeg,png,gif,webp,svg"
								bind:value={protectedExtensions}
								disabled={saving}
							/>
						</div>
					</div>

					<!-- Allowed domains -->
					<div class="space-y-2">
						<div>
							<Label for="allowed-domains" class="text-base font-medium">Allowed Domains</Label>
							<p class="text-sm text-muted-foreground">
								Domains that are allowed to link to your files (one per line). Your own domain is always allowed.
							</p>
						</div>
						<Textarea
							id="allowed-domains"
							placeholder="example.com&#10;trusted-site.com"
							bind:value={allowedDomainsText}
							disabled={saving}
							rows={4}
						/>
					</div>

					<!-- Allow empty referrer -->
					<div class="flex items-center justify-between gap-4 rounded-lg border p-4">
						<div class="space-y-0.5">
							<Label for="empty-referrer" class="font-medium">Allow Empty Referrer</Label>
							<p class="text-sm text-muted-foreground">
								Allow requests with no referrer header (e.g., direct browser access, bookmarks).
							</p>
						</div>
						<Switch
							id="empty-referrer"
							bind:checked={allowEmptyReferrer}
							disabled={saving}
						/>
					</div>

					<!-- Redirect URL -->
					<div class="space-y-2">
						<div>
							<Label for="redirect-url" class="text-base font-medium">Redirect URL</Label>
							<p class="text-sm text-muted-foreground">
								Where to redirect blocked requests. Leave empty to return a 403 Forbidden response.
							</p>
						</div>
						<Input
							id="redirect-url"
							placeholder="https://example.com/hotlink-blocked.html"
							bind:value={redirectUrl}
							disabled={saving}
						/>
					</div>
				</Card.Content>
				<Card.Footer class="flex justify-end border-t pt-6">
					<Button onclick={handleSave} disabled={saving || !hasChanges}>
						{#if saving}
							<Loader2 class="mr-2 h-4 w-4 animate-spin" />
							Saving...
						{:else}
							<Save class="mr-2 h-4 w-4" />
							Save Settings
						{/if}
					</Button>
				</Card.Footer>
			</Card.Root>
		{/if}
	{/if}
</div>
