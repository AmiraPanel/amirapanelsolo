<script lang="ts">
	// Community edition: there is no license and no Solo Full page here
	// (Solo Full is not in this repository), so the page is always shown.
	import type { Snippet } from 'svelte';

	interface Props {
		features?: Record<string, boolean> | null;
		checked?: boolean;
		bypass?: boolean;
		isAdmin: boolean;
		titleFor: (feature: string) => string;
		children: Snippet;
	}

	// features and checked stay as they are: nothing here reads them.
	let { children, features = $bindable(null), checked = $bindable(false) }: Props = $props();
</script>

{@render children()}
