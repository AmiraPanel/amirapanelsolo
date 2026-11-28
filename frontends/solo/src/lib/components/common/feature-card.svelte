<script lang="ts">
	import type { Component } from 'svelte';
	import { cn } from '$lib/utils';
	import { Badge } from '$lib/components/ui/badge';

	let {
		title,
		href,
		icon,
		iconColor = 'text-primary',
		iconBg = 'bg-primary/10',
		count,
		description,
		external = false,
		active = false,
		onclick
	}: {
		title: string;
		href?: string;
		icon: Component;
		iconColor?: string;
		iconBg?: string;
		count?: number | null;
		description?: string;
		external?: boolean;
		active?: boolean;
		onclick?: () => void;
	} = $props();

	const Icon = $derived(icon);

	let baseClass = $derived(
		cn(
			'flex flex-col items-center gap-2.5 rounded-xl border bg-card p-4 text-center',
			'transition-all hover:border-primary/30 hover:bg-accent/50 hover:shadow-sm',
			active && 'border-primary/50 bg-accent/30 shadow-sm'
		)
	);
</script>

{#if href && !onclick}
	<a
		{href}
		target={external ? '_blank' : undefined}
		rel={external ? 'noopener noreferrer' : undefined}
		class={baseClass}
	>
		<div class={cn('rounded-lg p-3', iconBg)}>
			<Icon class={cn('h-7 w-7', iconColor)} />
		</div>
		<div class="space-y-0.5">
			<p class="text-sm font-medium leading-none">{title}</p>
			{#if description}
				<p class="text-xs text-muted-foreground">{description}</p>
			{/if}
		</div>
		{#if count != null}
			<Badge variant="secondary" class="text-xs">{count}</Badge>
		{/if}
	</a>
{:else}
	<button
		type="button"
		class={baseClass}
		onclick={onclick}
	>
		<div class={cn('rounded-lg p-3', iconBg)}>
			<Icon class={cn('h-7 w-7', iconColor)} />
		</div>
		<div class="space-y-0.5">
			<p class="text-sm font-medium leading-none">{title}</p>
			{#if description}
				<p class="text-xs text-muted-foreground">{description}</p>
			{/if}
		</div>
		{#if count != null}
			<Badge variant="secondary" class="text-xs">{count}</Badge>
		{/if}
	</button>
{/if}
