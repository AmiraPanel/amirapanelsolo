<script lang="ts">
	import '../app.css';
	import { ModeWatcher } from 'mode-watcher';
	import type { Snippet } from 'svelte';

	let { children }: { children: Snippet } = $props();
</script>

<ModeWatcher />

<svelte:head>
	<title>Amira Solo</title>
	<meta name="description" content="Amira Solo - VPS Control Panel" />
</svelte:head>

{@render children()}

{#if import.meta.env.VITE_DEMO === '1'}
	{#await import('$lib/demo/demo-banner.svelte') then { default: DemoBanner }}
		<DemoBanner />
	{/await}
{/if}
