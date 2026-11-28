<script lang="ts">
	/** Tiny inline trend line (no axes); `values` are drawn left to right. */
	let {
		values,
		color = 'currentColor',
		width = 96,
		height = 24,
		label = 'Trend'
	}: { values: number[]; color?: string; width?: number; height?: number; label?: string } = $props();

	let path = $derived.by(() => {
		if (values.length < 2) return '';
		const max = Math.max(...values, 0.0001);
		const step = width / (values.length - 1);
		return values
			.map((v, i) => `${i === 0 ? 'M' : 'L'}${(i * step).toFixed(1)},${(height - 2 - (v / max) * (height - 4)).toFixed(1)}`)
			.join(' ');
	});
	let area = $derived(path ? `${path} L${width},${height} L0,${height} Z` : '');
</script>

{#if path}
	<svg {width} {height} viewBox="0 0 {width} {height}" role="img" aria-label={label} class="overflow-visible">
		<path d={area} fill={color} fill-opacity="0.15" stroke="none" />
		<path d={path} fill="none" stroke={color} stroke-width="1.5" stroke-linejoin="round" stroke-linecap="round" />
	</svg>
{:else}
	<span class="text-xs text-muted-foreground">—</span>
{/if}
