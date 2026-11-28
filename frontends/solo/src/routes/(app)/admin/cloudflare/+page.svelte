<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import * as Tabs from '$lib/components/ui/tabs';
	import * as Alert from '$lib/components/ui/alert';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { AlertTriangle } from '@lucide/svelte';
	import { cloudflareTabs } from '$lib/components/cloudflare/tabs';
	import { cloudflareApi } from '$lib/api/cloudflare';
	import type { GlobalCfConfig } from '$lib/types';

	let config = $state<GlobalCfConfig | null>(null);
	let loaded = $state(false);
	let loadError = $state<string | null>(null);
	const wanted = page.url.searchParams.get('tab');
	let tab = $state(cloudflareTabs.some((t) => t.value === wanted) ? (wanted as string) : 'zones');

	let tokenSet = $derived(!!config?.cf_token_set && !!config?.enabled);

	onMount(async () => {
		try {
			config = await cloudflareApi.getGlobalConfig();
		} catch (err) {
			loadError = err instanceof Error ? err.message : 'Failed to load Cloudflare settings';
		} finally {
			loaded = true;
		}
	});

	function setTab(v: string) {
		tab = v;
		const url = new URL(page.url);
		url.searchParams.set('tab', v);
		goto(url, { replaceState: true, keepFocus: true, noScroll: true });
	}
</script>

<svelte:head>
	<title>{pageTitle('Cloudflare', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Cloudflare"
		description="Zones your Cloudflare token reaches, which domains sync there, and whether the token has what each feature needs."
	/>

	{#if loadError}
		<Alert.Root variant="destructive">
			<AlertTriangle class="h-4 w-4" />
			<Alert.Description>{loadError}</Alert.Description>
		</Alert.Root>
	{:else if !loaded}
		<Skeleton class="h-64 w-full" />
	{:else}
		<div class="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
			<span>Global Cloudflare token:</span>
			{#if !config?.cf_token_set}
				<Badge variant="outline">not set</Badge>
				<a class="underline" href="/admin/settings">add it in Settings → DNS</a>
			{:else if !config.enabled}
				<Badge class="border-transparent bg-amber-500/15 text-amber-700 dark:text-amber-400">disabled</Badge>
			{:else if config.verification_status === 'valid'}
				<Badge class="border-transparent bg-emerald-500/15 text-emerald-700 dark:text-emerald-400">connected</Badge>
			{:else}
				<Badge class="border-transparent bg-amber-500/15 text-amber-700 dark:text-amber-400">{config.verification_status}</Badge>
			{/if}
		</div>

		<Tabs.Root value={tab} onValueChange={(v) => v && setTab(v)}>
			<Tabs.List>
				{#each cloudflareTabs as t (t.value)}
					<Tabs.Trigger value={t.value}>{t.label}</Tabs.Trigger>
				{/each}
			</Tabs.List>
			{#each cloudflareTabs as t (t.value)}
				<Tabs.Content value={t.value} class="mt-4">
					{#if tab === t.value}
						<t.component {tokenSet} />
					{/if}
				</Tabs.Content>
			{/each}
		</Tabs.Root>
	{/if}
</div>
