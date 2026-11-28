<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Chart } from 'chart.js/auto';
	import { mode } from 'mode-watcher';
	import type { WorkloadKind, WorkloadRange, WorkloadTimelinePoint } from '$lib/api/monitoring';
	import { KIND_ORDER, bucketLabel, formatBytesShort, formatCpu, kindColor, kindLabel, withAlpha } from './workload-kinds';

	/**
	 * Stacked area chart of CPU or memory by workload kind. Buckets without
	 * a sample (`has_data: false`) are drawn as gaps, not as zero.
	 */
	let {
		timeline,
		metric,
		range,
		hidden = []
	}: {
		timeline: WorkloadTimelinePoint[];
		metric: 'cpu' | 'mem';
		range: WorkloadRange;
		hidden?: WorkloadKind[];
	} = $props();

	let canvas = $state<HTMLCanvasElement | null>(null);
	let chart: Chart | null = null;
	let frame = 0;

	/** Kinds that have any value in the range (no empty legend entries). */
	let kinds = $derived(KIND_ORDER.filter((k) => timeline.some((p) => (p[metric][k] ?? 0) > 0)));

	function datasets() {
		return kinds.map((k) => ({
			label: kindLabel(k),
			data: timeline.map((p) => (p.has_data ? (p[metric][k] ?? 0) : null)),
			borderColor: kindColor(k),
			backgroundColor: withAlpha(kindColor(k), 0.35),
			fill: true,
			tension: 0.25,
			pointRadius: 0,
			pointHitRadius: 6,
			borderWidth: 1.5,
			hidden: hidden.includes(k),
			spanGaps: false
		}));
	}

	function themeColors() {
		const dark = mode.current === 'dark';
		return {
			grid: dark ? 'rgba(255, 255, 255, 0.08)' : 'rgba(0, 0, 0, 0.08)',
			tick: dark ? 'rgba(255, 255, 255, 0.6)' : 'rgba(0, 0, 0, 0.6)',
			legend: dark ? 'rgba(255, 255, 255, 0.8)' : 'rgba(0, 0, 0, 0.75)'
		};
	}

	const format = (v: number) => (metric === 'cpu' ? formatCpu(v) : formatBytesShort(v));

	$effect(() => {
		if (!canvas) return;
		const labels = timeline.map((p) => bucketLabel(p.t, range));
		const ds = datasets();
		const c = themeColors();
		if (chart) {
			chart.data.labels = labels;
			chart.data.datasets = ds;
			const scales = chart.options.scales as Record<string, { grid?: { color?: string }; ticks?: { color?: string } }>;
			for (const axis of Object.values(scales)) {
				if (axis.grid) axis.grid.color = c.grid;
				if (axis.ticks) axis.ticks.color = c.tick;
			}
			if (chart.options.plugins?.legend?.labels) chart.options.plugins.legend.labels.color = c.legend;
			chart.update('none');
			return;
		}
		const el = canvas;
		cancelAnimationFrame(frame);
		frame = requestAnimationFrame(() => {
			if (!el.isConnected || chart) return;
			chart = new Chart(el, {
				type: 'line',
				data: { labels, datasets: ds },
				options: {
					animation: false,
					responsive: true,
					maintainAspectRatio: false,
					interaction: { mode: 'index', intersect: false },
					scales: {
						y: {
							stacked: true,
							beginAtZero: true,
							grid: { color: c.grid },
							ticks: { color: c.tick, callback: (v) => format(Number(v)), maxTicksLimit: 6 }
						},
						x: {
							grid: { color: c.grid },
							ticks: { color: c.tick, maxTicksLimit: 8, maxRotation: 0, autoSkip: true }
						}
					},
					plugins: {
						legend: {
							position: 'bottom',
							labels: { usePointStyle: true, pointStyle: 'circle', boxWidth: 8, color: c.legend }
						},
						tooltip: {
							itemSort: (a, b) => Number(b.parsed.y) - Number(a.parsed.y),
							filter: (item) => Number(item.parsed.y) > 0,
							callbacks: {
								label: (ctx) => `${ctx.dataset.label}: ${format(Number(ctx.parsed.y))}`,
								footer: (items) => `Total: ${format(items.reduce((s, i) => s + Number(i.parsed.y || 0), 0))}`
							}
						}
					}
				}
			});
		});
	});

	onDestroy(() => {
		cancelAnimationFrame(frame);
		chart?.destroy();
		chart = null;
	});
</script>

<div class="relative h-64 w-full">
	<canvas
		bind:this={canvas}
		aria-label={metric === 'cpu' ? 'CPU use by workload kind over time' : 'Memory use by workload kind over time'}
	></canvas>
</div>
