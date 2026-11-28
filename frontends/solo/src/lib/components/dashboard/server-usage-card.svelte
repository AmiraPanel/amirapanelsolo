<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { Chart } from 'chart.js/auto';
	import { mode } from 'mode-watcher';
	import { Layers, ArrowRight } from '@lucide/svelte';
	import { monitoringApi, type WorkloadsSummary } from '$lib/api/monitoring';
	import * as Card from '$lib/components/ui/card';
	import { Button } from '$lib/components/ui/button';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import {
		formatBytesShort,
		formatCpu,
		kindColor,
		kindLabel,
		workloadOwner
	} from '$lib/components/monitoring/workload-kinds';

	/**
	 * Admin dashboard: "What uses the server" — the last one-minute sample
	 * split by kind (doughnut, CPU or memory) and the top consumers, linking
	 * to Monitoring → Apps & services. Hidden until the first sample.
	 */
	let summary = $state<WorkloadsSummary | null>(null);
	let loading = $state(true);
	let metric = $state<'cpu' | 'mem'>('cpu');

	let canvas = $state<HTMLCanvasElement | null>(null);
	let chart: Chart | null = null;
	let frame = 0;

	async function load() {
		try {
			summary = await monitoringApi.workloadsSummary(10);
		} catch {
			summary = null;
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		load();
		const timer = setInterval(() => {
			if (!document.hidden) load();
		}, 60_000);
		return () => clearInterval(timer);
	});

	let slices = $derived(
		(summary?.by_kind ?? [])
			.map((k) => ({ kind: k.kind, value: metric === 'cpu' ? k.cpu_pct : k.mem_bytes }))
			.filter((s) => s.value > 0)
	);
	let total = $derived(slices.reduce((s, x) => s + x.value, 0));
	let capacity = $derived(metric === 'cpu' ? (summary?.cores ?? 1) * 100 : (summary?.mem_total_bytes ?? 0));
	let top = $derived(
		[...(summary?.top ?? [])].sort((a, b) => (metric === 'cpu' ? b.cpu_pct - a.cpu_pct : b.mem_bytes - a.mem_bytes)).slice(0, 3)
	);

	const fmt = (v: number) => (metric === 'cpu' ? formatCpu(v) : formatBytesShort(v));

	$effect(() => {
		if (!canvas) return;
		const labels = slices.map((s) => kindLabel(s.kind));
		const values = slices.map((s) => s.value);
		const colors = slices.map((s) => kindColor(s.kind));
		const border = mode.current === 'dark' ? 'rgb(10, 10, 10)' : 'rgb(255, 255, 255)';
		if (chart && chart.canvas !== canvas) {
			// The card was hidden and shown again: a new canvas.
			chart.destroy();
			chart = null;
		}
		if (chart) {
			chart.data.labels = labels;
			chart.data.datasets[0].data = values;
			chart.data.datasets[0].backgroundColor = colors;
			chart.data.datasets[0].borderColor = border;
			chart.update('none');
			return;
		}
		const el = canvas;
		cancelAnimationFrame(frame);
		frame = requestAnimationFrame(() => {
			if (!el.isConnected || chart) return;
			chart = new Chart(el, {
				type: 'doughnut',
				data: { labels, datasets: [{ data: values, backgroundColor: colors, borderColor: border, borderWidth: 2 }] },
				options: {
					animation: false,
					responsive: true,
					maintainAspectRatio: false,
					cutout: '68%',
					plugins: {
						legend: { display: false },
						tooltip: { callbacks: { label: (ctx) => `${ctx.label}: ${fmt(Number(ctx.parsed))}` } }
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

{#if loading}
	<Skeleton class="h-56 w-full" />
{:else if summary?.sampled_at && slices.length > 0}
	<Card.Root>
		<Card.Header class="pb-3">
			<div class="flex items-center justify-between gap-2">
				<Card.Title class="flex items-center gap-2 text-base">
					<Layers class="h-4 w-4" />
					What uses the server
				</Card.Title>
				<div class="flex items-center gap-1">
					<Button variant={metric === 'cpu' ? 'secondary' : 'ghost'} size="sm" class="h-7 px-2 text-xs" onclick={() => (metric = 'cpu')}>CPU</Button>
					<Button variant={metric === 'mem' ? 'secondary' : 'ghost'} size="sm" class="h-7 px-2 text-xs" onclick={() => (metric = 'mem')}>Memory</Button>
				</div>
			</div>
		</Card.Header>
		<Card.Content class="space-y-4">
			<div class="flex items-center gap-4">
				<div class="relative h-28 w-28 shrink-0">
					<canvas bind:this={canvas} aria-label="{metric === 'cpu' ? 'CPU' : 'Memory'} by workload kind"></canvas>
					<div class="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
						<span class="text-sm font-semibold tabular-nums">{fmt(total)}</span>
						{#if capacity > 0}
							<span class="text-[10px] text-muted-foreground">{Math.min(100, (total / capacity) * 100).toFixed(0)}% used</span>
						{/if}
					</div>
				</div>
				<ul class="min-w-0 flex-1 space-y-1 text-xs">
					{#each [...slices].sort((a, b) => b.value - a.value).slice(0, 5) as s (s.kind)}
						<li class="flex items-center justify-between gap-2">
							<span class="inline-flex min-w-0 items-center gap-1.5">
								<span class="h-2 w-2 shrink-0 rounded-full" style="background-color: {kindColor(s.kind)}"></span>
								<span class="truncate">{kindLabel(s.kind)}</span>
							</span>
							<span class="tabular-nums text-muted-foreground">{fmt(s.value)}</span>
						</li>
					{/each}
				</ul>
			</div>
			<div class="space-y-2 border-t pt-3">
				<p class="text-xs font-medium text-muted-foreground">Top consumers</p>
				{#each top as w (`${w.kind}|${w.account_id ?? ''}|${w.name}`)}
					<div class="flex items-center justify-between gap-2 text-sm">
						<span class="inline-flex min-w-0 items-center gap-2">
							<span class="h-2 w-2 shrink-0 rounded-full" style="background-color: {kindColor(w.kind)}"></span>
							<span class="min-w-0">
								<span class="block truncate font-medium">{w.name}</span>
								<span class="block truncate text-xs text-muted-foreground">{workloadOwner(w)}</span>
							</span>
						</span>
						<span class="shrink-0 tabular-nums">{metric === 'cpu' ? formatCpu(w.cpu_pct) : formatBytesShort(w.mem_bytes)}</span>
					</div>
				{/each}
			</div>
			<Button variant="outline" size="sm" class="w-full" href="/monitoring#apps">
				Apps &amp; services
				<ArrowRight class="ml-1.5 h-3.5 w-3.5" />
			</Button>
		</Card.Content>
	</Card.Root>
{/if}
