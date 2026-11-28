<script lang="ts">
	// Analytics → Live (ported from Pro): requests on every site as they happen. The server
	// tails the access logs only while this page is open and keeps the last
	// 15 minutes in memory (nothing stored); addresses are masked until an
	// owner reveals one (written to the audit log).
	import { onDestroy, onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		ArrowLeft,
		Bot,
		Eye,
		Gauge,
		History,
		Loader2,
		Monitor,
		Pause,
		Play,
		Radio,
		ShieldCheck,
		Smartphone,
		Square,
		Tablet,
		Users,
		Zap
	} from '@lucide/svelte';
	import {
		analyticsLiveApi,
		connectLive,
		type LiveEvent,
		type LiveHello,
		type LiveStats
	} from '$lib/api/analytics-live';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Switch } from '$lib/components/ui/switch';
	import { Label } from '$lib/components/ui/label';
	import * as Card from '$lib/components/ui/card';
	import ThreatWorldMap from '$lib/components/analytics/world-map.svelte';
	import CountryFlag from '$lib/components/analytics/country-flag.svelte';
	import { formatMs, formatPct } from '$lib/api/analytics';

	const WINDOW_MS = 15 * 60 * 1000;
	const NOW_MS = 5 * 60 * 1000;
	const MAX_HELD = 20000;
	const FEED_ROWS = 150;
	const REPLAY_SECONDS = 60;
	const GREEN = '#22c55e';
	const GREY = '#94a3b8';
	const RED = '#ef4444';

	let hello = $state<LiveHello | null>(null);
	let stats = $state<LiveStats | null>(null);
	let connected = $state(false);
	let statusText = $state('Connecting…');
	let events = $state.raw<LiveEvent[]>([]);
	let now = $state(Date.now());
	let reducedMotion = $state(false);
	let map = $state<ReturnType<typeof ThreatWorldMap> | null>(null);

	// Filters
	let site = $state('');
	let country = $state('');
	let humansOnly = $state(false);
	let errorsOnly = $state(false);

	// Pause: the feed and map stop moving; new requests keep arriving.
	let paused = $state(false);
	let pausedAt = $state(0);

	// Replay of the last 15 minutes, 15x speed.
	let replay = $state<{ events: LiveEvent[]; start: number; from: number; to: number } | null>(null);
	let replayClock = $state(0);
	let replayTimer: ReturnType<typeof setInterval> | null = null;
	let replayIndex = 0;

	let revealed = $state<Record<number, string>>({});
	let revealing = $state<number | null>(null);

	let conn: { close: () => void } | null = null;
	let clock: ReturnType<typeof setInterval> | null = null;

	function color(e: LiveEvent): string {
		if (e.status >= 400) return RED;
		return e.bot ? GREY : GREEN;
	}

	function matches(e: LiveEvent): boolean {
		if (site && e.site !== site) return false;
		if (country && (e.country?.code ?? '') !== country) return false;
		if (humansOnly && e.bot) return false;
		if (errorsOnly && e.status < 400) return false;
		return true;
	}

	function add(list: LiveEvent[]) {
		if (!list.length) return;
		const cutoff = Date.now() - WINDOW_MS;
		const next = events.concat(list).filter((e) => e.ts >= cutoff);
		events = next.length > MAX_HELD ? next.slice(next.length - MAX_HELD) : next;
		if (!paused && !replay) {
			map?.play(
				list.filter(matches).map((e) => ({ ip: e.visitor, country: e.country, color: color(e) })),
				Math.min(2000, 300 * list.length)
			);
		}
	}

	onMount(() => {
		reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
		conn = connectLive({
			onHello: (h) => {
				hello = h;
				// A reconnect sends the last five minutes again: keep what is newer.
				const known = new Set(events.map((e) => e.id));
				add(h.events.filter((e) => !known.has(e.id)));
			},
			onEvents: add,
			onStats: (s) => (stats = s),
			onStatus: (ok, err) => {
				connected = ok;
				statusText = ok ? 'Live' : (err ?? 'Reconnecting…');
			}
		});
		clock = setInterval(() => (now = Date.now()), 1000);
	});

	onDestroy(() => {
		conn?.close();
		if (clock) clearInterval(clock);
		stopReplay();
	});

	function togglePause() {
		paused = !paused;
		pausedAt = paused ? (events.at(-1)?.id ?? 0) : 0;
	}

	async function startReplay() {
		try {
			const { events: list } = await analyticsLiveApi.recent();
			if (!list.length) {
				toast.info('Nothing happened in the last 15 minutes.');
				return;
			}
			stopReplay();
			const from = list[0].ts;
			const to = list[list.length - 1].ts;
			replay = { events: list, start: Date.now(), from, to };
			replayClock = from;
			replayIndex = 0;
			const speed = Math.max(1, (to - from) / (REPLAY_SECONDS * 1000));
			replayTimer = setInterval(() => {
				if (!replay) return;
				replayClock = replay.from + (Date.now() - replay.start) * speed;
				const batch: LiveEvent[] = [];
				while (replayIndex < replay.events.length && replay.events[replayIndex].ts <= replayClock) {
					batch.push(replay.events[replayIndex++]);
				}
				const shown = batch.filter(matches).slice(-40);
				if (shown.length) {
					map?.play(
						shown.map((e) => ({ ip: e.visitor, country: e.country, color: color(e) })),
						250
					);
				}
				if (replayIndex >= replay.events.length) stopReplay();
			}, 250);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not load the last 15 minutes');
		}
	}

	function stopReplay() {
		if (replayTimer) clearInterval(replayTimer);
		replayTimer = null;
		replay = null;
	}

	async function reveal(e: LiveEvent) {
		revealing = e.id;
		try {
			const r = await analyticsLiveApi.reveal(e.id);
			revealed = { ...revealed, [e.id]: r.ip };
			toast.success('Address shown. This was written to the audit log.');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not show the address');
		} finally {
			revealing = null;
		}
	}

	// What the feed and map show: live (or frozen while paused), or the replay.
	const source = $derived.by(() => {
		if (replay) return replay.events.filter((e) => e.ts <= replayClock);
		if (paused) return events.filter((e) => e.id <= pausedAt);
		return events;
	});
	const clockNow = $derived(replay ? replayClock : paused ? (source.at(-1)?.ts ?? now) : now);
	const feed = $derived.by(() => {
		const out: LiveEvent[] = [];
		for (let i = source.length - 1; i >= 0 && out.length < FEED_ROWS; i--) {
			if (matches(source[i])) out.push(source[i]);
		}
		return out;
	});
	const newWhilePaused = $derived(paused ? events.filter((e) => e.id > pausedAt).length : 0);

	// Right now: the last five minutes (site and country filters apply).
	const recent5 = $derived(
		source.filter(
			(e) =>
				e.ts >= clockNow - NOW_MS &&
				(!site || e.site === site) &&
				(!country || (e.country?.code ?? '') === country)
		)
	);
	const rightNow = $derived.by(() => {
		const visitors = new Set<string>();
		const bySite = new Map<string, Set<string>>();
		const pages = new Map<string, number>();
		const countries = new Map<string, { name: string; visitors: Set<string>; requests: number }>();
		let bots = 0;
		for (const e of recent5) {
			if (e.bot) {
				bots++;
			} else {
				visitors.add(e.visitor);
				let s = bySite.get(e.site);
				if (!s) bySite.set(e.site, (s = new Set()));
				s.add(e.visitor);
			}
			if (e.page) pages.set(`${e.site}${e.path}`, (pages.get(`${e.site}${e.path}`) ?? 0) + 1);
			if (e.country) {
				let c = countries.get(e.country.code);
				if (!c) countries.set(e.country.code, (c = { name: e.country.name, visitors: new Set(), requests: 0 }));
				c.requests++;
				if (!e.bot) c.visitors.add(e.visitor);
			}
		}
		return {
			visitors: visitors.size,
			sites: [...bySite].map(([s, v]) => ({ site: s, visitors: v.size })).sort((a, b) => b.visitors - a.visitors),
			pages: [...pages].map(([k, n]) => ({ key: k, count: n })).sort((a, b) => b.count - a.count).slice(0, 6),
			countries: [...countries]
				.map(([code, c]) => ({ code, name: c.name, visitors: c.visitors.size, requests: c.requests }))
				.sort((a, b) => b.visitors - a.visitors || b.requests - a.requests),
			botShare: recent5.length ? bots / recent5.length : 0,
			requests: recent5.length
		};
	});
	const rps = $derived(stats ? (site ? (stats.sites[site] ?? 0) : stats.rps) : null);

	// Map shading: requests and visitors per country in the last five
	// minutes, all filters applied.
	const counts = $derived.by(() => {
		const out: Record<string, { events: number; ips: number; name: string }> = {};
		const seen = new Map<string, Set<string>>();
		for (const e of recent5) {
			if (!e.country || !matches(e)) continue;
			const c = (out[e.country.code] ??= { events: 0, ips: 0, name: e.country.name });
			c.events++;
			let s = seen.get(e.country.code);
			if (!s) seen.set(e.country.code, (s = new Set()));
			s.add(e.visitor);
			c.ips = s.size;
		}
		return out;
	});

	const sites = $derived([...new Set(events.map((e) => e.site))].sort());
	const countryOptions = $derived(
		[...new Map(events.filter((e) => e.country).map((e) => [e.country!.code, e.country!.name]))]
			.map(([code, name]) => ({ code, name }))
			.sort((a, b) => a.name.localeCompare(b.name))
	);

	function time(ts: number): string {
		return new Date(ts).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
	}

	function statusClass(s: number): string {
		if (s >= 500) return 'bg-red-500/15 text-red-700 dark:text-red-300';
		if (s >= 400) return 'bg-amber-500/15 text-amber-700 dark:text-amber-300';
		if (s >= 300) return 'bg-blue-500/15 text-blue-700 dark:text-blue-300';
		return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300';
	}

	const selectClass =
		'h-8 rounded-md border border-input bg-background px-2 text-sm shadow-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';
</script>

<svelte:head>
	<title>Live Traffic - Amira Solo</title>
</svelte:head>

<div class="space-y-4">
	<PageHeader title="Live traffic" description="What people and bots are doing on your sites right now.">
		{#snippet actions()}
			<Button variant="outline" size="sm" href="/admin/analytics">
				<ArrowLeft class="mr-2 h-4 w-4" />
				Analytics
			</Button>
			{#if replay}
				<Button variant="outline" size="sm" onclick={stopReplay}>
					<Square class="mr-2 h-4 w-4" />
					Stop replay
				</Button>
			{:else}
				<Button variant="outline" size="sm" onclick={startReplay}>
					<History class="mr-2 h-4 w-4" />
					Replay last 15 min
				</Button>
				<Button variant={paused ? 'default' : 'outline'} size="sm" onclick={togglePause}>
					{#if paused}
						<Play class="mr-2 h-4 w-4" />
						Resume{newWhilePaused ? ` (${newWhilePaused} new)` : ''}
					{:else}
						<Pause class="mr-2 h-4 w-4" />
						Pause
					{/if}
				</Button>
			{/if}
		{/snippet}
	</PageHeader>

	<div class="flex flex-wrap items-center gap-x-5 gap-y-2 text-sm">
		<span class="inline-flex items-center gap-2">
			{#if replay}
				<History class="h-4 w-4 text-violet-500" />
				<span class="font-medium">Replaying</span>
				<span class="tabular-nums text-muted-foreground">{time(replayClock)}</span>
			{:else if paused}
				<Pause class="h-4 w-4 text-amber-500" />
				<span class="font-medium">Paused</span>
			{:else if connected}
				<span class="relative flex h-2.5 w-2.5">
					<span class="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75"></span>
					<span class="relative inline-flex h-2.5 w-2.5 rounded-full bg-emerald-500"></span>
				</span>
				<span class="font-medium">Live</span>
			{:else}
				<Loader2 class="h-4 w-4 animate-spin text-muted-foreground" />
				<span class="text-muted-foreground">{statusText}</span>
			{/if}
		</span>
		<label class="inline-flex items-center gap-2">
			<span class="text-muted-foreground">Site</span>
			<select class={selectClass} bind:value={site} aria-label="Site">
				<option value="">All sites</option>
				{#each sites as s (s)}
					<option value={s}>{s}</option>
				{/each}
			</select>
		</label>
		<label class="inline-flex items-center gap-2">
			<span class="text-muted-foreground">Country</span>
			<select class={selectClass} bind:value={country} aria-label="Country">
				<option value="">All countries</option>
				{#each countryOptions as c (c.code)}
					<option value={c.code}>{c.name}</option>
				{/each}
			</select>
		</label>
		<div class="inline-flex items-center gap-2">
			<Switch id="humans-only" bind:checked={humansOnly} />
			<Label for="humans-only" class="font-normal">People only</Label>
		</div>
		<div class="inline-flex items-center gap-2">
			<Switch id="errors-only" bind:checked={errorsOnly} />
			<Label for="errors-only" class="font-normal">Errors only</Label>
		</div>
	</div>

	<div class="grid gap-4 xl:grid-cols-3">
		<div class="relative overflow-hidden rounded-xl border border-[#1b3766] bg-[radial-gradient(ellipse_at_top,#12305e_0%,#0b1d3d_55%,#081631_100%)] xl:col-span-2">
			<div class="flex items-center justify-between px-4 pt-3 text-white">
				<div class="flex items-center gap-2 text-sm font-medium">
					<Radio class="h-4 w-4 text-[#5fc7ea]" />
					Visitors in the last 5 minutes
				</div>
				{#if hello}
					<div class="flex items-center gap-1.5 text-xs text-white/60">
						This server:
						{#if hello.server}
							<CountryFlag code={hello.server.code} name={hello.server.name} />
							{hello.server.name}
						{:else}
							unknown
						{/if}
					</div>
				{/if}
			</div>
			<ThreatWorldMap
				bind:this={map}
				{counts}
				serverCode={hello?.server?.code ?? null}
				{reducedMotion}
				stops={['#14335f', '#14532d', '#16a34a', '#4ade80', '#bbf7d0']}
				glow="#4ade80"
				pulseAll
				noun="requests"
				ipNoun={['visitor', 'visitors']}
				emptyText="Nobody right now"
				label="World map of visitors in the last five minutes"
			>
				{#snippet legend()}
					<span class="ml-3 inline-flex items-center gap-1"><span class="h-2 w-2 rounded-full" style="background:{GREEN}"></span>People</span>
					<span class="inline-flex items-center gap-1"><span class="h-2 w-2 rounded-full" style="background:{GREY}"></span>Bots</span>
					<span class="inline-flex items-center gap-1"><span class="h-2 w-2 rounded-full" style="background:{RED}"></span>Errors</span>
				{/snippet}
			</ThreatWorldMap>
			{#if hello && !hello.geoip_available}
				<p class="px-4 pb-3 text-xs text-amber-300">
					The country database is not installed yet: countries appear once the daily update has run.
				</p>
			{/if}
		</div>

		<Card.Root>
			<Card.Header class="pb-2">
				<Card.Title class="text-base">Right now</Card.Title>
				<Card.Description>
					Last 5 minutes{site ? ` on ${site}` : ', all sites'}{country ? `, ${countryOptions.find((c) => c.code === country)?.name ?? country}` : ''}.
				</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-4">
				<div class="grid grid-cols-3 gap-2">
					<div class="rounded-lg border p-2.5">
						<p class="flex items-center gap-1 text-xs text-muted-foreground"><Users class="h-3.5 w-3.5" />Visitors</p>
						<p class="text-xl font-semibold tabular-nums">{rightNow.visitors}</p>
					</div>
					<div class="rounded-lg border p-2.5">
						<p class="flex items-center gap-1 text-xs text-muted-foreground"><Zap class="h-3.5 w-3.5" />Requests/s</p>
						<p class="text-xl font-semibold tabular-nums">{rps === null ? '—' : rps}</p>
					</div>
					<div class="rounded-lg border p-2.5">
						<p class="flex items-center gap-1 text-xs text-muted-foreground"><Bot class="h-3.5 w-3.5" />Bots</p>
						<p class="text-xl font-semibold tabular-nums">{formatPct(rightNow.botShare, 0)}</p>
					</div>
				</div>

				{#if !site && rightNow.sites.length}
					<div>
						<p class="mb-1 text-xs font-medium text-muted-foreground">Visitors by site</p>
						<ul class="space-y-0.5 text-sm">
							{#each rightNow.sites.slice(0, 6) as s (s.site)}
								<li class="flex justify-between gap-2">
									<button type="button" class="truncate text-left hover:underline" onclick={() => (site = s.site)}>{s.site}</button>
									<span class="tabular-nums font-medium">{s.visitors}</span>
								</li>
							{/each}
						</ul>
					</div>
				{/if}

				<div>
					<p class="mb-1 text-xs font-medium text-muted-foreground">Top pages</p>
					{#if rightNow.pages.length}
						<ul class="space-y-0.5 text-sm">
							{#each rightNow.pages as pg (pg.key)}
								<li class="flex justify-between gap-2">
									<span class="truncate" title={pg.key}>{site ? pg.key.slice(site.length) : pg.key}</span>
									<span class="tabular-nums font-medium">{pg.count}</span>
								</li>
							{/each}
						</ul>
					{:else}
						<p class="text-sm text-muted-foreground">No page views.</p>
					{/if}
				</div>

				<div>
					<p class="mb-1 text-xs font-medium text-muted-foreground">Top countries</p>
					{#if rightNow.countries.length}
						<ul class="space-y-0.5 text-sm">
							{#each rightNow.countries.slice(0, 6) as c (c.code)}
								<li class="flex justify-between gap-2">
									<button type="button" class="flex min-w-0 items-center gap-1.5 truncate text-left hover:underline" onclick={() => (country = c.code)}>
										<CountryFlag code={c.code} name={c.name} />
										<span class="truncate">{c.name}</span>
									</button>
									<span class="shrink-0 tabular-nums text-muted-foreground">
										<span class="font-medium text-foreground">{c.visitors}</span> people · {c.requests} req
									</span>
								</li>
							{/each}
						</ul>
					{:else}
						<p class="text-sm text-muted-foreground">No country known yet.</p>
					{/if}
				</div>
				{#if hello?.truncated}
					<p class="text-xs text-muted-foreground">Busy server: these numbers use the latest requests only.</p>
				{/if}
			</Card.Content>
		</Card.Root>
	</div>

	<Card.Root>
		<Card.Header class="pb-2">
			<Card.Title class="flex items-center justify-between text-base">
				<span>Live feed</span>
				<span class="text-xs font-normal text-muted-foreground">
					Pages, forms, downloads, logins and errors. Images, scripts and styles are left out.
				</span>
			</Card.Title>
		</Card.Header>
		<Card.Content class="px-2 pb-2 sm:px-4">
			{#if feed.length === 0}
				<p class="py-10 text-center text-sm text-muted-foreground">
					{connected || replay ? 'Waiting for the next request…' : 'Connecting…'}
				</p>
			{:else}
				<ul class="divide-y">
					{#each feed as e (e.id)}
						<li class="flex items-start gap-3 py-2 text-sm">
							<span class="mt-1.5 h-2 w-2 shrink-0 rounded-full" style="background:{color(e)}" aria-hidden="true"></span>
							<span class="w-16 shrink-0 pt-0.5 text-xs tabular-nums text-muted-foreground">{time(e.ts)}</span>
							<div class="min-w-0 flex-1">
								<p class="truncate">
									{#if e.country}
										<CountryFlag code={e.country.code} name={e.country.name} class="mr-1" />
									{/if}
									<span class="font-medium">{e.bot ? (e.bot_name ?? 'A bot') : 'Someone'}{e.country ? ` from ${e.country.name}` : ''}{e.city ? `, ${e.city}` : ''}</span>
									<span class="text-muted-foreground">is</span>
									<span title={`${e.method} ${e.path}`}>{e.action}</span>
								</p>
								<p class="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-muted-foreground">
									<button type="button" class="hover:underline" onclick={() => (site = e.site)}>{e.site}</button>
									{#if e.device}
										<span class="inline-flex items-center gap-1">
											{#if e.device === 'mobile'}<Smartphone class="h-3 w-3" />{:else if e.device === 'tablet'}<Tablet class="h-3 w-3" />{:else}<Monitor class="h-3 w-3" />{/if}
											{e.browser}{e.os ? ` · ${e.os}` : ''}
										</span>
									{/if}
									<span class="rounded px-1.5 py-px font-medium tabular-nums {statusClass(e.status)}">{e.status}</span>
									{#if e.rt_ms !== null}
										<span class="inline-flex items-center gap-1 tabular-nums"><Gauge class="h-3 w-3" />{formatMs(e.rt_ms)}</span>
									{/if}
									<span class="inline-flex items-center gap-1 font-mono">
										{revealed[e.id] ?? e.ip_masked}
										{#if !revealed[e.id]}
											<button
												type="button"
												class="rounded p-0.5 hover:bg-muted hover:text-foreground"
												title="Show the full address (recorded in the audit log)"
												aria-label="Show the full address"
												disabled={revealing === e.id}
												onclick={() => reveal(e)}
											>
												{#if revealing === e.id}<Loader2 class="h-3 w-3 animate-spin" />{:else}<Eye class="h-3 w-3" />{/if}
											</button>
										{/if}
									</span>
								</p>
							</div>
						</li>
					{/each}
				</ul>
			{/if}
		</Card.Content>
	</Card.Root>

	<p class="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
		<ShieldCheck class="h-3.5 w-3.5 text-emerald-600" />
		Read from the access logs only while this page is open; the last 15 minutes are held in
		memory and nothing is saved. Addresses are hidden; showing one is recorded in the audit log.
		{#if hello}
			Countries: <a class="underline" href={hello.geoip_attribution_url} target="_blank" rel="noopener noreferrer">{hello.geoip_attribution}</a>.
		{/if}
		{#if stats?.dropped}
			<Badge variant="outline">{stats.dropped.toLocaleString()} bytes of very busy logs skipped</Badge>
		{/if}
	</p>
</div>
