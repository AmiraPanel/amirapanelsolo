<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { monitoringApi } from '$lib/api/monitoring';
	import { relativeTime } from '$lib/utils/format';
	import { isOffOptional } from '$lib/types';
	import type {
		ServerSnapshot,
		ServiceStatus,
		ProcessInfo,
		Alert
	} from '$lib/types';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import WorkloadsSection from '$lib/components/monitoring/workloads-section.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as AlertDialog from '$lib/components/ui/alert-dialog';
	import {
		RefreshCw,
		Cpu,
		MemoryStick,
		HardDrive,
		Network,
		Activity,
		Clock,
		Server,
		AlertTriangle,
		Bell,
		CheckCircle2,
		XCircle,
		Play,
		Square,
		RotateCw,
		Loader2
	} from '@lucide/svelte';

	import { Chart } from 'chart.js/auto';
	import { mode } from 'mode-watcher';

	// ── State ──────────────────────────────────────────────────────────
	let loading = $state(true);
	let snapshot = $state<ServerSnapshot | null>(null);
	let services = $state<ServiceStatus[]>([]);
	let processes = $state<ProcessInfo[]>([]);
	let alerts = $state<Alert[]>([]);
	let acknowledging = $state<Set<number>>(new Set());
	let managingService = $state<string | null>(null);
	let confirmAction = $state<{ name: string; displayName: string; action: 'stop' | 'restart' } | null>(null);
	let confirmOpen = $state(false);

	// Chart state
	let selectedRange = $state('1h');
	let chartsLoading = $state(false);
	let cpuRamCanvas = $state<HTMLCanvasElement | null>(null);
	let networkCanvas = $state<HTMLCanvasElement | null>(null);
	let cpuRamChart: Chart | null = null;
	let networkChart: Chart | null = null;
	let chartsInitialized = $state(false);

	// WebSocket state
	let ws: WebSocket | null = null;
	let wsRetryDelay = 1000;
	let wsRetryTimer: ReturnType<typeof setTimeout> | null = null;
	let wsConnected = $state(false);

	// ── Derived ────────────────────────────────────────────────────────
	let cpuPct = $derived(snapshot?.cpu_usage_pct ?? 0);
	let ramPct = $derived(snapshot?.ram_usage_pct ?? 0);
	let diskPct = $derived(snapshot?.disk_usage_pct ?? 0);
	let netRx = $derived(snapshot?.net_rx_kbs ?? 0);
	let netTx = $derived(snapshot?.net_tx_kbs ?? 0);
	let loadAvg = $derived(snapshot?.load_avg ?? 0);
	let uptimeSeconds = $derived(snapshot?.uptime_seconds ?? 0);

	let uptimeFormatted = $derived.by(() => {
		const s = uptimeSeconds;
		const days = Math.floor(s / 86400);
		const hours = Math.floor((s % 86400) / 3600);
		const minutes = Math.floor((s % 3600) / 60);
		const parts: string[] = [];
		if (days > 0) parts.push(`${days}d`);
		if (hours > 0) parts.push(`${hours}h`);
		parts.push(`${minutes}m`);
		return parts.join(' ');
	});

	let unacknowledgedCount = $derived(alerts.filter((a) => !a.acknowledged).length);

	// ── Color helpers ──────────────────────────────────────────────────
	function metricColor(pct: number): string {
		if (pct < 50) return 'text-emerald-600 dark:text-emerald-400';
		if (pct < 80) return 'text-amber-600 dark:text-amber-400';
		return 'text-red-600 dark:text-red-400';
	}

	function metricBgColor(pct: number): string {
		if (pct < 50) return 'bg-emerald-500';
		if (pct < 80) return 'bg-amber-500';
		return 'bg-red-500';
	}

	function severityVariant(severity: string): 'destructive' | 'secondary' | 'default' {
		if (severity === 'critical') return 'destructive';
		if (severity === 'warning') return 'secondary';
		return 'default';
	}

	function severityColor(severity: string): string {
		if (severity === 'critical')
			return 'bg-red-500/15 text-red-700 hover:bg-red-500/15 dark:text-red-400 border-red-500/20';
		if (severity === 'warning')
			return 'bg-amber-500/15 text-amber-700 hover:bg-amber-500/15 dark:text-amber-400 border-amber-500/20';
		return '';
	}

	// ── Format helpers ─────────────────────────────────────────────────
	function formatKbs(kbs: number): string {
		if (kbs < 1024) return `${kbs.toFixed(1)} KB/s`;
		return `${(kbs / 1024).toFixed(1)} MB/s`;
	}

	// ── Data Loading ───────────────────────────────────────────────────
	async function loadAll() {
		loading = true;
		try {
			const [snap, svc, proc, alertList] = await Promise.all([
				monitoringApi.snapshot(),
				monitoringApi.services(),
				monitoringApi.processes(),
				monitoringApi.alerts({ limit: 20 })
			]);
			snapshot = snap;
			services = svc;
			processes = proc;
			alerts = alertList;
		} catch (err) {
			toast.error('Failed to load monitoring data', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	// ── Chart Loading ──────────────────────────────────────────────────
	async function loadChartData(range: string) {
		chartsLoading = true;
		try {
			const [cpuHistory, ramHistory, rxHistory, txHistory] = await Promise.all([
				monitoringApi.history('cpu_usage_pct', range),
				monitoringApi.history('ram_usage_pct', range),
				monitoringApi.history('net_rx_kbs', range),
				monitoringApi.history('net_tx_kbs', range)
			]);

			updateCpuRamChart(cpuHistory, ramHistory, range);
			updateNetworkChart(rxHistory, txHistory, range);
			chartsInitialized = true;
		} catch (err) {
			toast.error('Failed to load chart data', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			chartsLoading = false;
		}
	}

	function extractLabelsAndValues(
		data: unknown[],
		range: string
	): { labels: string[]; values: number[] } {
		const labels: string[] = [];
		const values: number[] = [];

		for (const point of data) {
			const p = point as Record<string, unknown>;
			// Handle both raw MetricPoint and AggregatedMetricPoint
			const timestamp = (p.recorded_at ?? p.bucket_start) as string;
			const value = (p.value ?? p.value_avg) as number;

			if (timestamp) {
				const date = new Date(timestamp);
				let label: string;
				if (range === '1h' || range === '24h') {
					label = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
				} else {
					label = date.toLocaleDateString([], { month: 'short', day: 'numeric' });
				}
				labels.push(label);
			}
			values.push(typeof value === 'number' ? value : 0);
		}

		return { labels, values };
	}

	function updateCpuRamChart(cpuData: unknown[], ramData: unknown[], range: string) {
		if (!cpuRamCanvas) return;

		const cpu = extractLabelsAndValues(cpuData, range);
		const ram = extractLabelsAndValues(ramData, range);
		const labels = cpu.labels.length >= ram.labels.length ? cpu.labels : ram.labels;

		if (cpuRamChart) {
			cpuRamChart.data.labels = labels;
			cpuRamChart.data.datasets[0].data = cpu.values;
			cpuRamChart.data.datasets[1].data = ram.values;
			cpuRamChart.update();
			return;
		}

		cpuRamChart = new Chart(cpuRamCanvas, {
			type: 'line',
			data: {
				labels,
				datasets: [
					{
						label: 'CPU %',
						data: cpu.values,
						borderColor: 'rgb(59, 130, 246)',
						backgroundColor: 'rgba(59, 130, 246, 0.1)',
						fill: true,
						tension: 0.3,
						pointRadius: 0,
						borderWidth: 2
					},
					{
						label: 'RAM %',
						data: ram.values,
						borderColor: 'rgb(168, 85, 247)',
						backgroundColor: 'rgba(168, 85, 247, 0.1)',
						fill: true,
						tension: 0.3,
						pointRadius: 0,
						borderWidth: 2
					}
				]
			},
			options: {
				responsive: true,
				maintainAspectRatio: false,
				interaction: {
					mode: 'index',
					intersect: false
				},
				scales: {
					y: {
						min: 0,
						max: 100,
						ticks: {
							callback: (value) => `${value}%`
						},
						grid: {
							color: 'rgba(128, 128, 128, 0.1)'
						}
					},
					x: {
						ticks: {
							maxTicksLimit: 12
						},
						grid: {
							color: 'rgba(128, 128, 128, 0.1)'
						}
					}
				},
				plugins: {
					legend: {
						position: 'top',
						labels: {
							usePointStyle: true,
							pointStyle: 'circle'
						}
					},
					tooltip: {
						callbacks: {
							label: (ctx) => `${ctx.dataset.label}: ${Number(ctx.parsed.y).toFixed(1)}%`
						}
					}
				}
			}
		});
	}

	function updateNetworkChart(rxData: unknown[], txData: unknown[], range: string) {
		if (!networkCanvas) return;

		const rx = extractLabelsAndValues(rxData, range);
		const tx = extractLabelsAndValues(txData, range);
		const labels = rx.labels.length >= tx.labels.length ? rx.labels : tx.labels;

		if (networkChart) {
			networkChart.data.labels = labels;
			networkChart.data.datasets[0].data = rx.values;
			networkChart.data.datasets[1].data = tx.values;
			networkChart.update();
			return;
		}

		networkChart = new Chart(networkCanvas, {
			type: 'line',
			data: {
				labels,
				datasets: [
					{
						label: 'RX (KB/s)',
						data: rx.values,
						borderColor: 'rgb(34, 197, 94)',
						backgroundColor: 'rgba(34, 197, 94, 0.1)',
						fill: true,
						tension: 0.3,
						pointRadius: 0,
						borderWidth: 2
					},
					{
						label: 'TX (KB/s)',
						data: tx.values,
						borderColor: 'rgb(249, 115, 22)',
						backgroundColor: 'rgba(249, 115, 22, 0.1)',
						fill: true,
						tension: 0.3,
						pointRadius: 0,
						borderWidth: 2
					}
				]
			},
			options: {
				responsive: true,
				maintainAspectRatio: false,
				interaction: {
					mode: 'index',
					intersect: false
				},
				scales: {
					y: {
						min: 0,
						ticks: {
							callback: (value) => {
								const v = Number(value);
								return v >= 1024 ? `${(v / 1024).toFixed(0)} MB/s` : `${v} KB/s`;
							}
						},
						grid: {
							color: 'rgba(128, 128, 128, 0.1)'
						}
					},
					x: {
						ticks: {
							maxTicksLimit: 12
						},
						grid: {
							color: 'rgba(128, 128, 128, 0.1)'
						}
					}
				},
				plugins: {
					legend: {
						position: 'top',
						labels: {
							usePointStyle: true,
							pointStyle: 'circle'
						}
					},
					tooltip: {
						callbacks: {
							label: (ctx) => {
								const v = Number(ctx.parsed.y);
								const formatted =
									v >= 1024 ? `${(v / 1024).toFixed(1)} MB/s` : `${v.toFixed(1)} KB/s`;
								return `${ctx.dataset.label}: ${formatted}`;
							}
						}
					}
				}
			}
		});
	}

	// ── WebSocket ──────────────────────────────────────────────────────
	function connectWs() {
		if (typeof window === 'undefined') return;

		try {
			const url = monitoringApi.getWsUrl();
			ws = new WebSocket(url);

			ws.onopen = () => {
				// Send auth token as first message instead of URL param.
				const token = monitoringApi.getWsToken();
				if (token) {
					ws?.send(token);
				} else {
					ws?.close();
				}
			};

			ws.onmessage = (event) => {
				try {
					const data = JSON.parse(event.data);
					// Handle auth response
					if (data.error === 'unauthorized') {
						ws?.close();
						return;
					}
					if (data.authenticated) {
						wsConnected = true;
						wsRetryDelay = 1000;
						return;
					}
					// Regular snapshot data
					snapshot = data as ServerSnapshot;
				} catch {
					// Ignore malformed messages
				}
			};

			ws.onclose = () => {
				wsConnected = false;
				scheduleReconnect();
			};

			ws.onerror = () => {
				wsConnected = false;
				ws?.close();
			};
		} catch {
			scheduleReconnect();
		}
	}

	function scheduleReconnect() {
		if (wsRetryTimer) clearTimeout(wsRetryTimer);
		wsRetryTimer = setTimeout(() => {
			connectWs();
			wsRetryDelay = Math.min(wsRetryDelay * 2, 30000);
		}, wsRetryDelay);
	}

	function disconnectWs() {
		if (wsRetryTimer) {
			clearTimeout(wsRetryTimer);
			wsRetryTimer = null;
		}
		if (ws) {
			ws.onclose = null;
			ws.onerror = null;
			ws.close();
			ws = null;
		}
		wsConnected = false;
	}

	// ── Service Actions ────────────────────────────────────────────────
	function requestServiceAction(name: string, displayName: string, action: 'start' | 'stop' | 'restart') {
		if (managingService) return;
		if (action === 'start') {
			executeServiceAction(name, action);
		} else {
			confirmAction = { name, displayName, action };
			confirmOpen = true;
		}
	}

	async function executeServiceAction(name: string, action: 'start' | 'stop' | 'restart') {
		if (managingService) return;
		managingService = name;

		try {
			const updated = await monitoringApi.manageService(name, action);
			services = services.map((s) => (s.name === updated.name ? updated : s));
			const pastTense = action === 'stop' ? 'stopped' : action === 'restart' ? 'restarted' : 'started';
			toast.success(`${updated.display_name} ${pastTense} successfully`);
		} catch (err) {
			toast.error(`Failed to ${action} service`, {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			managingService = null;
		}
	}

	function handleConfirmAction() {
		if (confirmAction) {
			executeServiceAction(confirmAction.name, confirmAction.action);
		}
		confirmOpen = false;
		confirmAction = null;
	}

	function handleCancelAction() {
		confirmOpen = false;
		confirmAction = null;
	}

	// ── Alert Actions ──────────────────────────────────────────────────
	async function handleAcknowledge(alertId: number) {
		if (acknowledging.has(alertId)) return;
		acknowledging = new Set([...acknowledging, alertId]);

		try {
			await monitoringApi.acknowledgeAlert(alertId);
			alerts = alerts.map((a) => (a.id === alertId ? { ...a, acknowledged: true } : a));
			toast.success('Alert acknowledged');
		} catch (err) {
			toast.error('Failed to acknowledge alert', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			const next = new Set(acknowledging);
			next.delete(alertId);
			acknowledging = next;
		}
	}

	// ── Range change ───────────────────────────────────────────────────
	function selectRange(range: string) {
		selectedRange = range;
		loadChartData(range);
	}

	// ── Lifecycle ──────────────────────────────────────────────────────
	onMount(() => {
		loadAll();
		connectWs();

		// Auto-refresh top processes every 15 seconds
		const processInterval = setInterval(async () => {
			try {
				processes = await monitoringApi.processes();
			} catch {
				// Silently ignore — will retry next interval
			}
		}, 15000);

		return () => {
			disconnectWs();
			clearInterval(processInterval);
			if (cpuRamChart) {
				cpuRamChart.destroy();
				cpuRamChart = null;
			}
			if (networkChart) {
				networkChart.destroy();
				networkChart = null;
			}
		};
	});

	// Load chart data once canvases are bound
	$effect(() => {
		if (cpuRamCanvas && networkCanvas) {
			loadChartData(selectedRange);
		}
	});

	// Update chart colors when theme changes
	$effect(() => {
		const currentMode = mode.current;
		const gridColor = currentMode === 'dark' ? 'rgba(255, 255, 255, 0.1)' : 'rgba(0, 0, 0, 0.1)';
		const tickColor = currentMode === 'dark' ? 'rgba(255, 255, 255, 0.6)' : 'rgba(0, 0, 0, 0.6)';
		const legendColor = currentMode === 'dark' ? 'rgba(255, 255, 255, 0.8)' : 'rgba(0, 0, 0, 0.8)';

		for (const chart of [cpuRamChart, networkChart]) {
			if (!chart) continue;
			for (const axis of Object.values(chart.options.scales ?? {})) {
				const a = axis as Record<string, any>;
				if (a.grid) a.grid.color = gridColor;
				if (a.ticks) a.ticks.color = tickColor;
			}
			if (chart.options.plugins?.legend?.labels) {
				chart.options.plugins.legend.labels.color = legendColor;
			}
			chart.update('none');
		}
	});
</script>

<svelte:head>
	<title>Monitoring - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<!-- Page Header -->
	<PageHeader
		title="Monitoring"
		description="Real-time server monitoring and alerts"
	>
		{#snippet actions()}
			<div class="flex items-center gap-2">
				{#if wsConnected}
					<Badge class="bg-emerald-500/15 text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-400 border-emerald-500/20">
						<span class="mr-1.5 inline-block h-2 w-2 rounded-full bg-emerald-500 animate-pulse"></span>
						Live
					</Badge>
				{:else}
					<Badge variant="secondary">
						<span class="mr-1.5 inline-block h-2 w-2 rounded-full bg-muted-foreground"></span>
						Offline
					</Badge>
				{/if}
				<Button variant="outline" onclick={loadAll} disabled={loading}>
					<RefreshCw class="mr-2 h-4 w-4" />
					Refresh
				</Button>
			</div>
		{/snippet}
	</PageHeader>

	<!-- ── Live Stat Cards ──────────────────────────────────────────── -->
	{#if loading}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			{#each Array(4) as _, i (i)}
				<Card.Root>
					<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
						<Skeleton class="h-4 w-20" />
						<Skeleton class="h-4 w-4" />
					</Card.Header>
					<Card.Content>
						<Skeleton class="mb-2 h-8 w-20" />
						<Skeleton class="h-2 w-full rounded-full" />
					</Card.Content>
				</Card.Root>
			{/each}
		</div>
	{:else}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			<!-- CPU -->
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">CPU Usage</Card.Title>
					<Cpu class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold {metricColor(cpuPct)}">{cpuPct.toFixed(1)}%</div>
					<div class="mt-2 h-2 w-full rounded-full bg-muted">
						<div
							class="h-full rounded-full transition-all duration-500 {metricBgColor(cpuPct)}"
							style="width: {Math.min(cpuPct, 100)}%"
						></div>
					</div>
				</Card.Content>
			</Card.Root>

			<!-- RAM -->
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">RAM Usage</Card.Title>
					<MemoryStick class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold {metricColor(ramPct)}">{ramPct.toFixed(1)}%</div>
					<div class="mt-2 h-2 w-full rounded-full bg-muted">
						<div
							class="h-full rounded-full transition-all duration-500 {metricBgColor(ramPct)}"
							style="width: {Math.min(ramPct, 100)}%"
						></div>
					</div>
				</Card.Content>
			</Card.Root>

			<!-- Disk -->
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Disk Usage</Card.Title>
					<HardDrive class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold {metricColor(diskPct)}">{diskPct.toFixed(1)}%</div>
					<div class="mt-2 h-2 w-full rounded-full bg-muted">
						<div
							class="h-full rounded-full transition-all duration-500 {metricBgColor(diskPct)}"
							style="width: {Math.min(diskPct, 100)}%"
						></div>
					</div>
				</Card.Content>
			</Card.Root>

			<!-- Network -->
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Network I/O</Card.Title>
					<Network class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="space-y-1">
						<div class="flex items-center justify-between text-sm">
							<span class="text-muted-foreground">RX</span>
							<span class="font-medium text-emerald-600 dark:text-emerald-400">{formatKbs(netRx)}</span>
						</div>
						<div class="flex items-center justify-between text-sm">
							<span class="text-muted-foreground">TX</span>
							<span class="font-medium text-orange-600 dark:text-orange-400">{formatKbs(netTx)}</span>
						</div>
					</div>
				</Card.Content>
			</Card.Root>
		</div>
	{/if}

	<!-- ── Service Status ───────────────────────────────────────────── -->
	<Card.Root>
		<Card.Header>
			<div class="flex items-center justify-between">
				<div>
					<Card.Title>Service Status</Card.Title>
					<Card.Description>
						Status of core system services running on this server.
					</Card.Description>
				</div>
				{#if !loading}
					<div class="flex items-center gap-2 text-sm text-muted-foreground">
						<Server class="h-4 w-4" />
						{services.filter((s) => s.active).length}/{services.filter((s) => !isOffOptional(s)).length} active
					</div>
				{/if}
			</div>
		</Card.Header>
		<Card.Content>
			{#if loading}
				<div class="flex flex-wrap gap-3">
					{#each Array(9) as _, i (i)}
						<Skeleton class="h-8 w-28 rounded-md" />
					{/each}
				</div>
			{:else if services.length === 0}
				<p class="text-sm text-muted-foreground">No service information available.</p>
			{:else}
				<div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
					{#each services as service (service.name)}
						{@const isManaging = managingService === service.name}
						<div
							class="flex items-center justify-between rounded-md border px-3 py-2.5 {service.active ? 'border-emerald-500/30 bg-emerald-500/5' : isOffOptional(service) ? 'border-muted bg-muted/30' : 'border-red-500/30 bg-red-500/5'}"
						>
							<div class="flex items-center gap-2">
								{#if isManaging}
									<Loader2 class="h-4 w-4 animate-spin text-muted-foreground" />
								{:else if service.active}
									<span class="inline-block h-2.5 w-2.5 rounded-full bg-emerald-500"></span>
								{:else if isOffOptional(service)}
									<span class="inline-block h-2.5 w-2.5 rounded-full bg-gray-400"></span>
								{:else}
									<span class="inline-block h-2.5 w-2.5 rounded-full bg-red-500"></span>
								{/if}
								<span class="text-sm font-medium">{service.display_name}</span>
								{#if isOffOptional(service)}
									<span class="text-xs text-muted-foreground">(optional)</span>
								{/if}
							</div>
							<div class="flex items-center gap-1">
								<Button
									variant="ghost"
									size="icon"
									class="h-7 w-7"
									disabled={service.active || isManaging || !!managingService}
									onclick={() => requestServiceAction(service.name, service.display_name, 'start')}
									title="Start"
								>
									<Play class="h-3.5 w-3.5" />
								</Button>
								<Button
									variant="ghost"
									size="icon"
									class="h-7 w-7"
									disabled={!service.active || isManaging || !!managingService}
									onclick={() => requestServiceAction(service.name, service.display_name, 'stop')}
									title="Stop"
								>
									<Square class="h-3.5 w-3.5" />
								</Button>
								<Button
									variant="ghost"
									size="icon"
									class="h-7 w-7"
									disabled={isManaging || !!managingService}
									onclick={() => requestServiceAction(service.name, service.display_name, 'restart')}
									title="Restart"
								>
									<RotateCw class="h-3.5 w-3.5" />
								</Button>
							</div>
						</div>
					{/each}
				</div>
			{/if}
		</Card.Content>
	</Card.Root>

	<!-- ── Charts ────────────────────────────────────────────────────── -->
	<Card.Root>
		<Card.Header>
			<div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
				<div>
					<Card.Title>Performance History</Card.Title>
					<Card.Description>
						Historical CPU, RAM, and network metrics over time.
					</Card.Description>
				</div>
				<div class="flex items-center gap-1">
					{#each ['1h', '24h', '7d', '30d'] as range (range)}
						<Button
							variant={selectedRange === range ? 'default' : 'outline'}
							size="sm"
							onclick={() => selectRange(range)}
							disabled={chartsLoading}
						>
							{range}
						</Button>
					{/each}
				</div>
			</div>
		</Card.Header>
		<Card.Content>
			{#if chartsLoading && !chartsInitialized}
				<div class="grid gap-6 lg:grid-cols-2">
					<Skeleton class="h-64 w-full rounded-md" />
					<Skeleton class="h-64 w-full rounded-md" />
				</div>
			{:else}
				<div class="grid gap-6 lg:grid-cols-2">
					<div class="space-y-2">
						<h4 class="text-sm font-medium text-muted-foreground">CPU & RAM Usage</h4>
						<div class="relative h-64">
							<canvas bind:this={cpuRamCanvas}></canvas>
							{#if chartsLoading}
								<div class="absolute inset-0 flex items-center justify-center bg-background/50">
									<RefreshCw class="h-5 w-5 animate-spin text-muted-foreground" />
								</div>
							{/if}
						</div>
					</div>
					<div class="space-y-2">
						<h4 class="text-sm font-medium text-muted-foreground">Network I/O</h4>
						<div class="relative h-64">
							<canvas bind:this={networkCanvas}></canvas>
							{#if chartsLoading}
								<div class="absolute inset-0 flex items-center justify-center bg-background/50">
									<RefreshCw class="h-5 w-5 animate-spin text-muted-foreground" />
								</div>
							{/if}
						</div>
					</div>
				</div>
			{/if}
		</Card.Content>
	</Card.Root>

	<!-- ── Apps & services (per-workload usage) ─────────────────────── -->
	<WorkloadsSection />

	<!-- ── System Info & Top Processes ───────────────────────────────── -->
	<Card.Root>
		<Card.Header>
			<div class="flex items-center justify-between">
				<div>
					<Card.Title>System Information</Card.Title>
					<Card.Description>
						Server uptime, load average, and top processes by CPU usage.
					</Card.Description>
				</div>
			</div>
		</Card.Header>
		<Card.Content class="space-y-6">
			<!-- Uptime & Load -->
			{#if loading}
				<div class="flex gap-6">
					<Skeleton class="h-16 w-40" />
					<Skeleton class="h-16 w-40" />
				</div>
			{:else}
				<div class="flex flex-wrap gap-6">
					<div class="flex items-center gap-3 rounded-md border px-4 py-3">
						<Clock class="h-5 w-5 text-muted-foreground" />
						<div>
							<p class="text-sm font-medium">Uptime</p>
							<p class="text-lg font-bold">{uptimeFormatted}</p>
						</div>
					</div>
					<div class="flex items-center gap-3 rounded-md border px-4 py-3">
						<Activity class="h-5 w-5 text-muted-foreground" />
						<div>
							<p class="text-sm font-medium">Load Average</p>
							<p class="text-lg font-bold">{loadAvg.toFixed(2)}</p>
						</div>
					</div>
				</div>
			{/if}

			<!-- Top Processes -->
			<div>
				<h4 class="mb-3 text-sm font-medium">Top Processes</h4>
				{#if loading}
					<div class="rounded-md border overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>User</Table.Head>
									<Table.Head>PID</Table.Head>
									<Table.Head>CPU %</Table.Head>
									<Table.Head>MEM %</Table.Head>
									<Table.Head>Command</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each Array(5) as _, i (i)}
									<Table.Row>
										<Table.Cell><Skeleton class="h-4 w-16" /></Table.Cell>
										<Table.Cell><Skeleton class="h-4 w-12" /></Table.Cell>
										<Table.Cell><Skeleton class="h-4 w-10" /></Table.Cell>
										<Table.Cell><Skeleton class="h-4 w-10" /></Table.Cell>
										<Table.Cell><Skeleton class="h-4 w-48" /></Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
				{:else if processes.length === 0}
					<p class="text-sm text-muted-foreground">No process data available.</p>
				{:else}
					<div class="rounded-md border overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>User</Table.Head>
									<Table.Head>PID</Table.Head>
									<Table.Head>CPU %</Table.Head>
									<Table.Head>MEM %</Table.Head>
									<Table.Head>Command</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each processes.slice(0, 10) as proc (proc.pid)}
									<Table.Row>
										<Table.Cell class="font-mono text-sm">{proc.user}</Table.Cell>
										<Table.Cell class="font-mono text-sm text-muted-foreground">{proc.pid}</Table.Cell>
										<Table.Cell>
											<span class="font-mono text-sm {parseFloat(proc.cpu) > 50 ? 'text-red-600 dark:text-red-400 font-semibold' : ''}">
												{proc.cpu}
											</span>
										</Table.Cell>
										<Table.Cell>
											<span class="font-mono text-sm {parseFloat(proc.mem) > 50 ? 'text-amber-600 dark:text-amber-400 font-semibold' : ''}">
												{proc.mem}
											</span>
										</Table.Cell>
										<Table.Cell class="max-w-xs truncate font-mono text-sm text-muted-foreground">
											{proc.command}
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
				{/if}
			</div>
		</Card.Content>
	</Card.Root>

	<!-- ── Alerts ────────────────────────────────────────────────────── -->
	<Card.Root>
		<Card.Header>
			<div class="flex items-center justify-between">
				<div>
					<Card.Title>Alerts</Card.Title>
					<Card.Description>
						Recent system alerts and notifications.
						{#if unacknowledgedCount > 0}
							<span class="ml-1 font-medium text-amber-600 dark:text-amber-400">
								{unacknowledgedCount} unacknowledged
							</span>
						{/if}
					</Card.Description>
				</div>
				{#if unacknowledgedCount > 0}
					<Badge variant="secondary">
						<Bell class="mr-1 h-3 w-3" />
						{unacknowledgedCount}
					</Badge>
				{/if}
			</div>
		</Card.Header>
		<Card.Content>
			{#if loading}
				<div class="space-y-3">
					{#each Array(3) as _, i (i)}
						<div class="flex items-start gap-3 rounded-md border p-3">
							<Skeleton class="h-5 w-16 rounded-full" />
							<div class="flex-1 space-y-2">
								<Skeleton class="h-4 w-3/4" />
								<Skeleton class="h-3 w-24" />
							</div>
							<Skeleton class="h-8 w-24" />
						</div>
					{/each}
				</div>
			{:else if alerts.length === 0}
				<div class="flex flex-col items-center justify-center py-8 text-center">
					<CheckCircle2 class="mb-3 h-10 w-10 text-emerald-500" />
					<p class="text-sm font-medium">No alerts</p>
					<p class="text-sm text-muted-foreground">Everything is running smoothly.</p>
				</div>
			{:else}
				<div class="space-y-3">
					{#each alerts as alert (alert.id)}
						{@const isAcking = acknowledging.has(alert.id)}
						<div
							class="flex items-start gap-3 rounded-md border p-3 {alert.acknowledged ? 'opacity-60' : ''}"
						>
							{#if alert.severity === 'critical'}
								<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-red-500" />
							{:else if alert.severity === 'warning'}
								<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
							{:else}
								<Bell class="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />
							{/if}

							<div class="min-w-0 flex-1">
								<div class="flex items-center gap-2">
									<Badge class={severityColor(alert.severity)}>
										{alert.severity}
									</Badge>
									<span class="text-xs text-muted-foreground">{alert.alert_type}</span>
								</div>
								<p class="mt-1 text-sm">{alert.message}</p>
								<p class="mt-1 text-xs text-muted-foreground">
									{relativeTime(alert.created_at)}
									{#if alert.acknowledged && alert.acknowledged_by}
										<span class="ml-2">
											Acknowledged by {alert.acknowledged_by}
										</span>
									{/if}
								</p>
							</div>

							{#if !alert.acknowledged}
								<Button
									variant="outline"
									size="sm"
									onclick={() => handleAcknowledge(alert.id)}
									disabled={isAcking}
								>
									{#if isAcking}
										<RefreshCw class="mr-1.5 h-3 w-3 animate-spin" />
									{:else}
										<CheckCircle2 class="mr-1.5 h-3 w-3" />
									{/if}
									Acknowledge
								</Button>
							{:else}
								<Badge variant="secondary" class="shrink-0">
									<CheckCircle2 class="mr-1 h-3 w-3" />
									Acknowledged
								</Badge>
							{/if}
						</div>
					{/each}
				</div>
			{/if}
		</Card.Content>
	</Card.Root>

	<!-- ── Confirmation Dialog ────────────────────────────────────── -->
	<AlertDialog.Root bind:open={confirmOpen}>
		<AlertDialog.Content>
			<AlertDialog.Header>
				<AlertDialog.Title>
					{confirmAction?.action === 'stop' ? 'Stop' : 'Restart'} {confirmAction?.displayName}?
				</AlertDialog.Title>
				<AlertDialog.Description>
					{#if confirmAction?.action === 'stop'}
						This will stop the <strong>{confirmAction.displayName}</strong> service. Any active connections will be interrupted.
					{:else}
						This will restart the <strong>{confirmAction?.displayName}</strong> service. There may be a brief interruption.
					{/if}
				</AlertDialog.Description>
			</AlertDialog.Header>
			<AlertDialog.Footer>
				<AlertDialog.Cancel onclick={handleCancelAction}>Cancel</AlertDialog.Cancel>
				<AlertDialog.Action onclick={handleConfirmAction}>
					{confirmAction?.action === 'stop' ? 'Stop Service' : 'Restart Service'}
				</AlertDialog.Action>
			</AlertDialog.Footer>
		</AlertDialog.Content>
	</AlertDialog.Root>
</div>
