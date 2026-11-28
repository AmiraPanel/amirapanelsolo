<script lang="ts">
	import { onMount } from 'svelte';
	import { branding, sanitizeCssColor, type BrandingState } from '$lib/stores/branding';
	import { Toaster } from '$lib/components/ui/sonner';
	import ThemeToggle from '$lib/components/common/theme-toggle.svelte';
	import { Server } from '@lucide/svelte';
	import type { Snippet } from 'svelte';

	let { children }: { children: Snippet } = $props();

	let brandingState = $state<BrandingState | null>(null);

	$effect(() => {
		const unsub = branding.subscribe((state) => {
			brandingState = state;
		});
		return unsub;
	});

	onMount(() => {
		branding.load();
	});
</script>

<svelte:head>
	<title>Setup - {brandingState?.panel_name ?? 'Amira Solo'}</title>
	{#if sanitizeCssColor(brandingState?.primary_color)}
		{@html `<style>:root { --primary: ${sanitizeCssColor(brandingState?.primary_color)}; }</style>`}
	{/if}
</svelte:head>

<div class="flex min-h-svh flex-col bg-background">
	<!-- Header -->
	<header class="flex h-14 shrink-0 items-center justify-between border-b border-border/50 px-4 md:px-6">
		<div class="flex items-center gap-3">
			{#if brandingState?.logo_url}
				<img
					src={brandingState.logo_url}
					alt={brandingState.panel_name}
					class="h-8 w-auto"
				/>
			{:else}
				<div class="flex h-8 w-8 items-center justify-center rounded-lg bg-primary/10">
					<Server class="h-4 w-4 text-primary" />
				</div>
			{/if}
			<span class="text-lg font-semibold text-foreground">
				{brandingState?.panel_name ?? 'Amira Solo'}
			</span>
		</div>
		<ThemeToggle />
	</header>

	<!-- Content -->
	<main class="flex flex-1 items-start justify-center p-4 pt-8 md:p-6 md:pt-12">
		<div class="w-full max-w-2xl">
			{@render children()}
		</div>
	</main>

	<!-- Footer -->
	<footer class="py-4 text-center">
		<p class="text-xs text-muted-foreground">
			{brandingState?.footer_text ?? 'Amira Solo -- AmiraTech'}
		</p>
	</footer>
</div>

<Toaster />
