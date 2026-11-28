<script lang="ts">
	// Time range of the analytics pages: the presets, or chosen from–to days
	// (the browser's date picker; UTC days, like the charts).
	import { CalendarRange } from '@lucide/svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import * as Popover from '$lib/components/ui/popover';
	import {
		DAILY_RETENTION_DAYS,
		HOURLY_RETENTION_DAYS,
		RANGE_OPTIONS as RANGES,
		periodLabel,
		retentionWarnings,
		utcDay,
		type AnalyticsPeriod
	} from '$lib/api/analytics';

	let { period = $bindable() }: { period: AnalyticsPeriod } = $props();

	let open = $state(false);
	let from = $state(utcDay(6));
	let to = $state(utcDay(0));
	const warnings = $derived(retentionWarnings(from, to));
	const invalid = $derived(!from || !to || from > to || from > utcDay(0));

	function openCustom(isOpen: boolean) {
		open = isOpen;
		if (isOpen && period.range === 'custom') {
			from = period.from;
			to = period.to;
		}
	}

	function apply() {
		if (invalid) return;
		period = { range: 'custom', from, to };
		open = false;
	}
</script>

<div class="flex flex-wrap items-center gap-2" role="group" aria-label="Time range">
	{#each RANGES as r (r.key)}
		<Button
			variant={period.range === r.key ? 'default' : 'outline'}
			size="sm"
			aria-pressed={period.range === r.key}
			onclick={() => (period = { range: r.key })}
		>
			{r.label}
		</Button>
	{/each}
	<Popover.Root {open} onOpenChange={openCustom}>
		<Popover.Trigger>
			{#snippet child({ props })}
				<Button
					{...props}
					variant={period.range === 'custom' ? 'default' : 'outline'}
					size="sm"
					aria-pressed={period.range === 'custom'}
				>
					<CalendarRange class="mr-2 h-4 w-4" />
					{period.range === 'custom' ? periodLabel(period.from, period.to) : 'Custom…'}
				</Button>
			{/snippet}
		</Popover.Trigger>
		<Popover.Content class="w-80" align="start">
			<form
				class="space-y-3"
				onsubmit={(e) => {
					e.preventDefault();
					apply();
				}}
			>
				<p class="text-sm font-medium">Choose the days</p>
				<div class="grid grid-cols-2 gap-2">
					<div class="space-y-1">
						<Label for="range-from" class="text-xs">From</Label>
						<Input
							id="range-from"
							type="date"
							bind:value={from}
							min={utcDay(DAILY_RETENTION_DAYS - 1)}
							max={utcDay(0)}
						/>
					</div>
					<div class="space-y-1">
						<Label for="range-to" class="text-xs">To</Label>
						<Input id="range-to" type="date" bind:value={to} min={from} max={utcDay(0)} />
					</div>
				</div>
				{#each warnings as w (w)}
					<p class="text-xs text-amber-700 dark:text-amber-400">{w}</p>
				{/each}
				<p class="text-xs text-muted-foreground">
					Days are UTC (server time), like the charts. Daily numbers are kept for
					{DAILY_RETENTION_DAYS} days, hour by hour for {HOURLY_RETENTION_DAYS} days; one or two
					recent days are shown by hour.
				</p>
				<div class="flex justify-end gap-2">
					<Button type="button" variant="ghost" size="sm" onclick={() => (open = false)}>Cancel</Button>
					<Button type="submit" size="sm" disabled={invalid}>Show</Button>
				</div>
			</form>
		</Popover.Content>
	</Popover.Root>
</div>
