<script lang="ts">
	import type { Snippet } from 'svelte';

	// Solo: single user is always admin — no role gating needed
	let { children }: { children: Snippet } = $props();
</script>

{@render children()}
