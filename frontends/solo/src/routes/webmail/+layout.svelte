<script lang="ts">
	import type { Snippet } from 'svelte';
	import { onMount } from 'svelte';
	import { Loader2 } from '@lucide/svelte';
	import { Toaster } from '$lib/components/ui/sonner';
	import * as Tooltip from '$lib/components/ui/tooltip';
	import { branding, sanitizeCssColor, type BrandingState } from '$lib/stores/branding';
	import type { LayoutData } from './$types';

	let { data, children }: { data: LayoutData; children: Snippet } = $props();

	let brand = $state<BrandingState | null>(null);

	$effect(() => branding.subscribe((b) => (brand = b)));

	onMount(() => {
		if (!data.redirectTo) branding.load();
	});

	let primary = $derived(sanitizeCssColor(brand?.primary_color));

	// Branding colour (validated by sanitizeCssColor), applied through the CSSOM
	// rather than an inline <style> so the webmail's strict CSP (no
	// 'unsafe-inline' styles) does not block it.
	$effect(() => {
		const root = document.documentElement.style;
		if (!primary) return;
		root.setProperty('--primary', primary);
		root.setProperty('--ring', primary);
		return () => {
			root.removeProperty('--primary');
			root.removeProperty('--ring');
		};
	});
	// Favicon: only same-origin paths or https URLs from the branding settings.
	let favicon = $derived.by(() => {
		const f = brand?.favicon_url;
		if (!f) return null;
		if (f.startsWith('/') && !f.startsWith('//')) return f;
		try {
			return new URL(f).protocol === 'https:' ? f : null;
		} catch {
			return null;
		}
	});
</script>

<svelte:head>
	{#if favicon}
		<link rel="icon" href={favicon} />
	{/if}
	<meta name="referrer" content="no-referrer" />
</svelte:head>

{#if data.redirectTo}
	<div class="flex min-h-svh flex-col items-center justify-center gap-3 bg-background p-6 text-center" role="status">
		<Loader2 class="h-6 w-6 animate-spin text-primary" aria-hidden="true" />
		<p class="text-sm text-muted-foreground">Opening webmail…</p>
		<a class="text-sm text-primary underline-offset-4 hover:underline" href={data.redirectTo}>Continue to webmail</a>
	</div>
{:else}
	<Tooltip.Provider delayDuration={400}>
		{@render children()}
	</Tooltip.Provider>
	<Toaster position="bottom-right" richColors closeButton />
{/if}
