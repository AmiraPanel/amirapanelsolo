<script lang="ts">
	import type { Component, Snippet } from 'svelte';
	import { PackageOpen } from '@lucide/svelte';

	let {
		icon: Icon = PackageOpen,
		title = 'No items found',
		description = '',
		actions
	}: {
		icon?: Component;
		title?: string;
		description?: string;
		actions?: Snippet;
	} = $props();
</script>

<div class="flex flex-col items-center justify-center py-12 text-center">
	<div class="mb-4 rounded-full bg-muted p-3">
		<Icon class="h-6 w-6 text-muted-foreground" />
	</div>
	<h3 class="text-lg font-medium">{title}</h3>
	{#if description}
		<p class="mt-1 text-sm text-muted-foreground">{description}</p>
	{/if}
	{#if actions}
		<div class="mt-4">
			{@render actions()}
		</div>
	{/if}
</div>
