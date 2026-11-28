<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Input } from '$lib/components/ui/input';
	import { Button } from '$lib/components/ui/button';
	import { Search, X } from '@lucide/svelte';

	let {
		value = $bindable(''),
		placeholder = 'Search...',
		debounceMs = 300,
		onsearch
	}: {
		value: string;
		placeholder?: string;
		debounceMs?: number;
		onsearch?: (query: string) => void;
	} = $props();

	let timeout: ReturnType<typeof setTimeout>;
	onDestroy(() => clearTimeout(timeout));

	function handleInput(e: Event) {
		const target = e.target as HTMLInputElement;
		value = target.value;
		clearTimeout(timeout);
		timeout = setTimeout(() => {
			onsearch?.(value);
		}, debounceMs);
	}

	function clear() {
		value = '';
		onsearch?.('');
	}
</script>

<div class="relative">
	<Search class="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
	<Input
		type="search"
		{placeholder}
		value={value}
		oninput={handleInput}
		class="pl-8 pr-8"
	/>
	{#if value}
		<Button
			variant="ghost"
			size="icon"
			class="absolute right-0 top-0 h-9 w-9"
			onclick={clear}
		>
			<X class="h-4 w-4" />
		</Button>
	{/if}
</div>
