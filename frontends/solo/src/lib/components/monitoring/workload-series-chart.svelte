<script lang="ts">
	import { onDestroy } from 'svelte';
	import { Chart } from 'chart.js/auto';
	import { mode } from 'mode-watcher';
	import type { WorkloadRange, WorkloadSeries } from '$lib/api/monitoring';
	import { bucketLabel, formatBytesShort, formatCpu, formatRate } from './workload-kinds';

	/** One workload over time: CPU (left axis) and memory (right axis), or network. */
	let { series, range, view }: { series: WorkloadSeries; range: WorkloadRange; view: 'usage' | 'network' } = $props();

	let canvas = $state<HTMLCanvasElement | null>(null);
	let chart: Chart | null = null;
	let frame = 0;

	function build() {
		const dark = mode.current === 'dark';
		const grid = dark ? 'rgba(255, 255, 255, 0.08)' : 'rgba(0, 0, 0, 0.08)';
		const tick = dark ? 'rgba(255, 255, 255, 0.6)' : 'rgba(0, 0, 0, 0.6)';
		const labels = series.points.map((p) => bucketLabel(p.t, range));
		const line = (label: string, data: (number | null)[], color: string, axis: string, dash?: number[]) => ({
			label,
			data,
			borderColor: color,
			backgroundColor: color.replace('rgb(', 'rgba(').replace(')', ', 0.12)'),
			fill: !dash,
			tension: 0.25,
			pointRadius: 0,
			pointHitRadius: 6,
			borderWidth: dash ? 1 : 2,
			borderDash: dash,
			yAxisID: axis
		});
		const datasets =
			view === 'usage'
				? [
						line('CPU', series.points.map((p) => p.cpu_pct), 'rgb(21, 101, 192)', 'y'),
						line('CPU peak', series.points.map((p) => p.cpu_peak_pct), 'rgb(21, 101, 192)', 'y', [4, 3]),
						line('Memory', series.points.map((p) => p.mem_bytes), 'rgb(236, 72, 153)', 'y1')
					]
				: [
						line('Received', series.points.map((p) => p.net_rx_bps), 'rgb(34, 197, 94)', 'y'),
						line('Sent', series.points.map((p) => p.net_tx_bps), 'rgb(77, 208, 225)', 'y')
					];
		const fmtY = (v: number) => (view === 'usage' ? formatCpu(v) : formatRate(v));
		return {
			labels,
			datasets,
			scales: {
				y: { beginAtZero: true, position: 'left' as const, grid: { color: grid }, ticks: { color: tick, maxTicksLimit: 6, callback: (v: number | string) => fmtY(Number(v)) } },
				y1: {
					display: view === 'usage',
					beginAtZero: true,
					position: 'right' as const,
					grid: { drawOnChartArea: false },
					ticks: { color: tick, maxTicksLimit: 6, callback: (v: number | string) => formatBytesShort(Number(v)) }
				},
				x: { grid: { color: grid }, ticks: { color: tick, maxTicksLimit: 8, maxRotation: 0 } }
			},
			legend: dark ? 'rgba(255, 255, 255, 0.8)' : 'rgba(0, 0, 0, 0.75)'
		};
	}

	$effect(() => {
		if (!canvas) return;
		const b = build();
		chart?.destroy();
		chart = null;
		const el = canvas;
		cancelAnimationFrame(frame);
		frame = requestAnimationFrame(() => {
			if (!el.isConnected) return;
			chart?.destroy();
			chart = new Chart(el, {
				type: 'line',
				data: { labels: b.labels, datasets: b.datasets },
				options: {
					animation: false,
					responsive: true,
					maintainAspectRatio: false,
					interaction: { mode: 'index', intersect: false },
					scales: b.scales,
					plugins: {
						legend: { position: 'bottom', labels: { usePointStyle: true, pointStyle: 'circle', boxWidth: 8, color: b.legend } },
						tooltip: {
							callbacks: {
								label: (ctx) => {
									const v = Number(ctx.parsed.y);
									const text = ctx.dataset.yAxisID === 'y1' ? formatBytesShort(v) : view === 'usage' ? formatCpu(v) : formatRate(v);
									return `${ctx.dataset.label}: ${text}`;
								}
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

<div class="relative h-56 w-full">
	<canvas bind:this={canvas} aria-label={view === 'usage' ? 'CPU and memory over time' : 'Network throughput over time'}></canvas>
</div>
