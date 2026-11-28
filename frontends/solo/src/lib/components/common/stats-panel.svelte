<script lang="ts">
	import { cn } from '$lib/utils';
	import { Separator } from '$lib/components/ui/separator';
	import * as Card from '$lib/components/ui/card';

	let {
		title = 'Statistics',
		infoItems,
		usageItems,
		planName
	}: {
		title?: string;
		infoItems?: Array<{ label: string; value: string }>;
		usageItems: Array<{ label: string; used: number; limit: number; unit?: string }>;
		planName?: string | null;
	} = $props();

	function getBarColor(pct: number): string {
		if (pct < 60) return 'bg-emerald-500';
		if (pct < 80) return 'bg-amber-500';
		return 'bg-red-500';
	}
</script>

<Card.Root>
	<Card.Header class="pb-3">
		<Card.Title class="text-base">{title}</Card.Title>
		{#if planName}
			<Card.Description>Plan: <span class="font-medium">{planName}</span></Card.Description>
		{/if}
	</Card.Header>
	<Card.Content class="space-y-4">
		{#if infoItems?.length}
			<div class="space-y-2 text-sm">
				{#each infoItems as item (item.label)}
					<div class="flex justify-between gap-2">
						<span class="text-muted-foreground shrink-0">{item.label}</span>
						<span class="font-medium truncate text-right">{item.value}</span>
					</div>
				{/each}
			</div>
			<Separator />
		{/if}

		{#each usageItems as item (item.label)}
			{@const pct = item.limit > 0 ? Math.min(100, Math.round((item.used / item.limit) * 100)) : 0}
			<div class="space-y-1.5">
				<div class="flex items-center justify-between text-sm">
					<span>{item.label}</span>
					<span class="text-xs text-muted-foreground">
						{item.used}{item.unit ? ` ${item.unit}` : ''} / {item.limit}{item.unit ? ` ${item.unit}` : ''}
					</span>
				</div>
				<div class="h-2 w-full overflow-hidden rounded-full bg-secondary">
					<div
						class={cn('h-full rounded-full transition-all', getBarColor(pct))}
						style="width: {pct}%"
					></div>
				</div>
			</div>
		{/each}
	</Card.Content>
</Card.Root>
