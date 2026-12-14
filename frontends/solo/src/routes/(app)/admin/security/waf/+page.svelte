<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { securityApi } from '$lib/api/security';
	import { wafApi } from '$lib/api/waf';
	import type { WafConfig } from '$lib/types';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import WafEventsPanel from '$lib/components/security/waf-events-panel.svelte';
	import VirtualPatchesCard from '$lib/components/security/virtual-patches-card.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Switch } from '$lib/components/ui/switch';
	import * as Card from '$lib/components/ui/card';
	import * as Select from '$lib/components/ui/select';
	import * as Alert from '$lib/components/ui/alert';
	import {
		RefreshCw,
		Save,
		X,
		Plus,
		ToggleLeft,
		ToggleRight,
		TriangleAlert
	} from '@lucide/svelte';

	let loading = $state(true);
	let config = $state<WafConfig | null>(null);
	let savingConfig = $state(false);

	// Local form state
	let wafEnabled = $state(false);
	let paranoiaLevel = $state('1');
	let newDisabledRule = $state('');

	// Ubuntu 22.04 has no nginx ModSecurity module: the WAF cannot be turned
	// on (turning it off still works).
	let moduleMissing = $derived(config !== null && config.module_available === false);

	async function loadAll() {
		loading = true;
		try {
			await loadConfig();
		} finally {
			loading = false;
		}
	}

	async function loadConfig() {
		try {
			config = await securityApi.getWafConfig();
			wafEnabled = config.enabled;
			paranoiaLevel = config.paranoia_level.toString();
		} catch (err) {
			toast.error('Failed to load WAF config', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	onMount(() => {
		loadAll();
	});

	async function saveConfig() {
		savingConfig = true;
		try {
			config = await securityApi.updateWafConfig({
				enabled: wafEnabled,
				paranoia_level: parseInt(paranoiaLevel),
				disabled_rules: config?.disabled_rules ?? []
			});
			toast.success('WAF configuration saved');
		} catch (err) {
			toast.error('Failed to save WAF config', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
			// Nothing was saved: the controls show what is saved.
			if (config) {
				wafEnabled = config.enabled;
				paranoiaLevel = String(config.paranoia_level);
			}
		} finally {
			savingConfig = false;
		}
	}

	async function removeDisabledRule(ruleId: string) {
		if (!config) return;
		const updatedRules = config.disabled_rules.filter((r) => r !== ruleId);
		try {
			config = await securityApi.updateWafConfig({ disabled_rules: updatedRules });
			toast.success(`Rule ${ruleId} re-enabled`);
		} catch (err) {
			toast.error('Failed to enable rule', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	async function addDisabledRule() {
		if (!newDisabledRule.trim() || !config) return;
		const updatedRules = [...config.disabled_rules, newDisabledRule.trim()];
		try {
			config = await securityApi.updateWafConfig({ disabled_rules: updatedRules });
			newDisabledRule = '';
			toast.success('Rule disabled');
		} catch (err) {
			toast.error('Failed to disable rule', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}
</script>

<svelte:head>
	<title>WAF Rules - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Web Application Firewall"
		description="Configure ModSecurity WAF rules and review blocked requests"
	>
		{#snippet actions()}
			<Button variant="outline" onclick={loadAll} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	{#if loading}
		<div class="space-y-4">
			<Skeleton class="h-48 w-full" />
			<Skeleton class="h-64 w-full" />
		</div>
	{:else}
		<!-- WAF Configuration -->
		<Card.Root>
			<Card.Header>
				<Card.Title>WAF Configuration</Card.Title>
				<Card.Description>ModSecurity web application firewall settings</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-4">
				{#if moduleMissing}
					<Alert.Root variant="destructive">
						<TriangleAlert class="h-4 w-4" />
						<Alert.Title>The WAF isn't available on this server</Alert.Title>
						<Alert.Description>
							The WAF needs Ubuntu 24.04 or newer: the nginx ModSecurity module
							(libnginx-mod-http-modsecurity) isn't packaged for this Ubuntu release, and nginx would
							refuse a website with the WAF turned on. Bot protection and the IP blocklist work
							without it.
						</Alert.Description>
					</Alert.Root>
				{/if}
				<div class="flex items-center justify-between rounded-md border p-4">
					<div class="space-y-1">
						<p class="text-sm font-medium">WAF Enabled</p>
						<p class="text-xs text-muted-foreground">
							Protects every website on this server, including websites you add later
						</p>
					</div>
					<Switch
						bind:checked={wafEnabled}
						disabled={moduleMissing && !wafEnabled}
						aria-label="WAF enabled"
					/>
				</div>

				<div class="space-y-2">
					<Label>Paranoia Level</Label>
					<Select.Root type="single" bind:value={paranoiaLevel}>
						<Select.Trigger class="w-[200px]">
							Level {paranoiaLevel}
						</Select.Trigger>
						<Select.Content>
							<Select.Item value="1">Level 1 - Low (recommended)</Select.Item>
							<Select.Item value="2">Level 2 - Medium</Select.Item>
							<Select.Item value="3">Level 3 - High</Select.Item>
							<Select.Item value="4">Level 4 - Paranoid</Select.Item>
						</Select.Content>
					</Select.Root>
					<p class="text-xs text-muted-foreground">
						Higher levels detect more threats but may cause false positives.
					</p>
				</div>

				<Button onclick={saveConfig} disabled={savingConfig}>
					{#if savingConfig}
						<RefreshCw class="mr-2 h-4 w-4 animate-spin" />
						Saving...
					{:else}
						<Save class="mr-2 h-4 w-4" />
						Save Configuration
					{/if}
				</Button>
			</Card.Content>
		</Card.Root>

		<!-- Disabled Rules -->
		<Card.Root>
			<Card.Header>
				<Card.Title>Disabled Rules</Card.Title>
				<Card.Description>
					OWASP CRS rules switched off on every website. For a false positive on one site, use
					<em>Allow this</em> on the blocked request below instead: it switches one rule off for one field
					on one page only. Panel defaults can be switched off here too (1000010: JSON body inspection,
					1000011: refusing invalid JSON).
				</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-4">
				<div class="flex gap-2">
					<Input
						placeholder="Rule ID to disable..."
						bind:value={newDisabledRule}
						class="max-w-xs"
					/>
					<Button variant="outline" onclick={addDisabledRule} disabled={!newDisabledRule.trim()}>
						<Plus class="mr-2 h-4 w-4" />
						Disable Rule
					</Button>
				</div>

				{#if config && config.disabled_rules.length > 0}
					<div class="flex flex-wrap gap-2">
						{#each config.disabled_rules as ruleId (ruleId)}
							<Badge variant="secondary" class="gap-1 pl-3 pr-1">
								{ruleId}
								<button
									class="ml-1 rounded-full p-0.5 hover:bg-muted"
									onclick={() => removeDisabledRule(ruleId)}
								>
									<X class="h-3 w-3" />
									<span class="sr-only">Remove</span>
								</button>
							</Badge>
						{/each}
					</div>
				{:else}
					<p class="text-sm text-muted-foreground">No rules are currently disabled.</p>
				{/if}
			</Card.Content>
		</Card.Root>

		<!-- Virtual patching + file-change watch for WordPress (Solo Full) -->
		<VirtualPatchesCard />

		<!-- Blocked requests (explained) + per-site exceptions -->
		<WafEventsPanel {wafApi} allowAllSites reloadNote="nginx is tested and reloaded; this takes a few seconds." />
	{/if}
</div>
