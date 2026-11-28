<script lang="ts">
	// The traffic chart as a picture for the printed report: Chart.js draws
	// on a fixed-size canvas (no resize when the print layout kicks in),
	// then the canvas becomes an <img>, which every browser prints.
	import { onMount } from 'svelte';
	import { Chart } from 'chart.js/auto';
	import type { SeriesPoint as AnalyticsPoint } from '$lib/api/analytics';

	/** "14:00" (hour, UTC) or "Oct 16" (day). */
	function pointLabel(t: string): string {
		if (t.includes('T')) return t.slice(11, 16);
		return new Date(`${t}T00:00:00Z`).toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });
	}

	let { series, onready }: { series: AnalyticsPoint[]; onready?: () => void } = $props();

	let src = $state('');

	onMount(() => {
		const holder = document.createElement('div');
		holder.style.cssText = 'position:fixed;left:-10000px;top:0;width:1600px;height:560px;';
		const canvas = document.createElement('canvas');
		canvas.width = 1600;
		canvas.height = 560;
		holder.appendChild(canvas);
		document.body.appendChild(holder);
		const hourly = series[0]?.t.includes('T') ?? false;
		const font = getComputedStyle(document.body).fontFamily;
		const chart = new Chart(canvas, {
			type: 'line',
			data: {
				labels: series.map((p) => pointLabel(p.t)),
				datasets: [
					{
						label: 'Visitors',
						data: series.map((p) => p.visitors),
						borderColor: 'rgb(21, 101, 192)',
						backgroundColor: 'rgba(21, 101, 192, 0.15)',
						fill: true,
						tension: 0.3,
						cubicInterpolationMode: 'monotone',
						pointRadius: hourly || series.length > 45 ? 0 : 4,
						borderWidth: 4
					},
					{
						label: 'Page views',
						data: series.map((p) => p.pageviews),
						borderColor: 'rgb(0, 151, 167)',
						backgroundColor: 'rgba(77, 208, 225, 0.12)',
						fill: true,
						tension: 0.3,
						cubicInterpolationMode: 'monotone',
						pointRadius: hourly || series.length > 45 ? 0 : 4,
						borderWidth: 4
					}
				]
			},
			options: {
				animation: false,
				responsive: false,
				devicePixelRatio: 1,
				scales: {
					y: {
						beginAtZero: true,
						ticks: { precision: 0, font: { size: 22, family: font }, color: '#475569' },
						grid: { color: 'rgba(100, 116, 139, 0.18)' }
					},
					x: {
						ticks: { maxTicksLimit: 12, font: { size: 22, family: font }, color: '#475569' },
						grid: { color: 'rgba(100, 116, 139, 0.12)' }
					}
				},
				plugins: {
					legend: {
						position: 'top',
						labels: { usePointStyle: true, pointStyle: 'circle', font: { size: 24, family: font }, color: '#0f172a' }
					}
				}
			}
		});
		src = canvas.toDataURL('image/png');
		chart.destroy();
		holder.remove();
		onready?.();
	});
</script>

{#if src}
	<img {src} alt="Visitors and page views over the period" class="block h-auto w-full" />
{/if}
