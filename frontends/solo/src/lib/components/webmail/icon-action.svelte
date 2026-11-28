<script lang="ts">
	import type { Component } from 'svelte';
	import * as Tooltip from '$lib/components/ui/tooltip';
	import { Button } from '$lib/components/ui/button';
	import { cn } from '$lib/utils';

	let {
		label,
		icon: Icon,
		shortcut,
		onclick,
		disabled = false,
		pressed,
		class: className,
		iconClass,
		testid
	}: {
		label: string;
		icon: Component<{ class?: string }>;
		shortcut?: string;
		onclick?: (e: MouseEvent) => void;
		disabled?: boolean;
		/** Toggle buttons (star): reported as aria-pressed. */
		pressed?: boolean;
		class?: string;
		iconClass?: string;
		testid?: string;
	} = $props();
</script>

<Tooltip.Root>
	<Tooltip.Trigger>
		{#snippet child({ props })}
			<Button
				{...props}
				variant="ghost"
				size="icon"
				class={cn('h-8 w-8', className)}
				aria-label={label}
				aria-pressed={pressed}
				aria-keyshortcuts={shortcut}
				data-testid={testid}
				{disabled}
				{onclick}
			>
				<Icon class={cn('h-4 w-4', iconClass)} />
			</Button>
		{/snippet}
	</Tooltip.Trigger>
	<Tooltip.Content>
		{label}{#if shortcut}<kbd class="ml-2 rounded border bg-muted px-1 font-mono text-[10px] text-muted-foreground">{shortcut}</kbd>{/if}
	</Tooltip.Content>
</Tooltip.Root>
