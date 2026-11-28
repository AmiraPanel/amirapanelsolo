<script lang="ts" module>
	import worldData from 'world-atlas/countries-110m.json';
	import { NUMERIC_TO_ALPHA2 as N2A, NAME_TO_ALPHA2 as NM2A } from './world-codes';

	type WorldGeometry = { id?: string; properties: { name: string } };
	/** Every country on the map, by name (for "where is this server"). */
	export const countryList: { code: string; name: string }[] = (() => {
		const geoms = (worldData as unknown as { objects: { countries: { geometries: WorldGeometry[] } } })
			.objects.countries.geometries;
		const seen = new Map<string, string>();
		for (const g of geoms) {
			const code = N2A[String(g.id)] ?? NM2A[g.properties.name];
			if (code && code !== 'AQ' && !seen.has(code)) seen.set(code, g.properties.name);
		}
		for (const [code, name] of [
			['SG', 'Singapore'],
			['HK', 'Hong Kong'],
			['MO', 'Macao'],
			['BH', 'Bahrain'],
			['MT', 'Malta'],
			['MU', 'Mauritius'],
			['MV', 'Maldives'],
			['LU', 'Luxembourg']
		])
			if (!seen.has(code)) seen.set(code, name);
		return [...seen].map(([code, name]) => ({ code, name })).sort((a, b) => a.name.localeCompare(b.name));
	})();
</script>

<script lang="ts">
	// World map (copied from Pro's Security → Threat Map, used by Analytics →
	// Live here): countries
	// shaded by attempts, glowing hot spots, and an arc from the attacker's
	// country to this server for every new event (`play`).
	import { geoNaturalEarth1, geoPath, geoCentroid, geoGraticule10 } from 'd3-geo';
	import { feature } from 'topojson-client';
	import type { Feature, FeatureCollection, Geometry } from 'geojson';
	import type { Topology, GeometryCollection } from 'topojson-specification';
	import world from 'world-atlas/countries-110m.json';
	import { NUMERIC_TO_ALPHA2, NAME_TO_ALPHA2 } from './world-codes';
	import type { Snippet } from 'svelte';
	import CountryFlag from './country-flag.svelte';

	/** An arc to play: a threat event, or anything with an address and a country. */
	type MapEvent = {
		ip: string;
		country: { code: string } | null;
		kind?: string;
		/** Arc colour; threat events colour by `kind`. */
		color?: string;
	};

	// Navy -> blue -> cyan -> amber -> red.
	const THREAT_STOPS = ['#1d3d70', '#1565c0', '#3fb6e0', '#ffb74d', '#ef5350'];

	let {
		counts,
		serverCode,
		reducedMotion = false,
		stops = THREAT_STOPS,
		glow = '#ff7043',
		pulseAll = false,
		noun = 'attempts',
		ipNoun = ['address', 'addresses'],
		emptyText = 'No blocked traffic',
		label = 'World map of blocked traffic by country',
		legend
	}: {
		/** alpha-2 -> { events, ips, name } */
		counts: Record<string, { events: number; ips: number; name: string }>;
		serverCode: string | null;
		reducedMotion?: boolean;
		/** Country shading, fewest to most. */
		stops?: string[];
		/** Colour of the hot-spot glow. */
		glow?: string;
		/** Every hot spot pulses (not only the busiest). */
		pulseAll?: boolean;
		/** Tooltip words: "<n> attempts from <n> addresses". */
		noun?: string;
		ipNoun?: [string, string];
		emptyText?: string;
		label?: string;
		/** Replaces the threat legend at the bottom. */
		legend?: Snippet;
	} = $props();

	const W = 960;
	const H = 470;

	type CountryShape = { code: string; name: string; d: string; centroid: [number, number] };

	const topo = world as unknown as Topology<{ countries: GeometryCollection<{ name: string }> }>;
	const geo = feature(topo, topo.objects.countries) as unknown as FeatureCollection<
		Geometry,
		{ name: string }
	>;
	// Antarctica only takes space.
	const land = geo.features.filter((f) => f.id !== '010');
	const projection = geoNaturalEarth1().fitExtent(
		[
			[8, 8],
			[W - 8, H - 8]
		],
		{ type: 'FeatureCollection', features: land } as FeatureCollection
	);
	const path = geoPath(projection);
	const graticule = path(geoGraticule10()) ?? '';

	const shapes: CountryShape[] = land.map((f: Feature<Geometry, { name: string }>) => {
		const code = NUMERIC_TO_ALPHA2[String(f.id)] ?? NAME_TO_ALPHA2[f.properties.name] ?? '';
		const c = projection(geoCentroid(f)) ?? [W / 2, H / 2];
		return { code, name: f.properties.name, d: path(f) ?? '', centroid: [c[0], c[1]] };
	});
	const centroidOf = new Map<string, [number, number]>();
	for (const s of shapes) {
		// The largest shape wins (France over its overseas parts is already
		// one feature; this keeps the first for duplicates).
		if (s.code && !centroidOf.has(s.code)) centroidOf.set(s.code, s.centroid);
	}
	// Small countries missing from the 110m shapes.
	const EXTRA: Record<string, [number, number]> = {
		SG: [103.8, 1.35],
		HK: [114.17, 22.32],
		MO: [113.54, 22.19],
		BH: [50.55, 26.07],
		MT: [14.4, 35.9],
		MU: [57.55, -20.25],
		MV: [73.5, 4.2],
		LU: [6.13, 49.61],
		AD: [1.52, 42.55],
		MC: [7.42, 43.74],
		LI: [9.55, 47.16],
		SM: [12.46, 43.94],
		BB: [-59.55, 13.15],
		SC: [55.45, -4.62]
	};
	function point(code: string | null | undefined): [number, number] | null {
		if (!code) return null;
		const c = centroidOf.get(code);
		if (c) return c;
		const ll = EXTRA[code];
		if (!ll) return null;
		const p = projection(ll);
		return p ? [p[0], p[1]] : null;
	}

	const server = $derived<[number, number]>(point(serverCode) ?? point('LA') ?? [W * 0.76, H * 0.5]);
	const max = $derived(Math.max(1, ...Object.values(counts).map((c) => c.events)));

	function hex(h: string) {
		return [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
	}
	function shade(t: number): string {
		const x = Math.min(0.9999, Math.max(0, t)) * (stops.length - 1);
		const i = Math.floor(x);
		const [a, b] = [hex(stops[i]), hex(stops[i + 1])];
		const f = x - i;
		return `rgb(${a.map((v, k) => Math.round(v + (b[k] - v) * f)).join(',')})`;
	}
	function intensity(events: number) {
		return Math.log1p(events) / Math.log1p(max);
	}

	const hotspots = $derived(
		Object.entries(counts)
			.map(([code, c]) => ({ code, ...c, p: point(code) }))
			.filter((h): h is typeof h & { p: [number, number] } => !!h.p)
			.sort((a, b) => a.events - b.events)
	);

	// ── Arcs ──────────────────────────────────────────────────────────
	type Arc = { id: number; d: string; from: [number, number]; color: string; delay: number };
	let arcs = $state<Arc[]>([]);
	let impacts = $state<{ id: number; delay: number; color: string }[]>([]);
	let nextId = 0;

	function hash(s: string) {
		let h = 0;
		for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0;
		return h;
	}

	function arcPath(from: [number, number], to: [number, number]) {
		const [x1, y1] = from;
		const [x2, y2] = to;
		const dx = x2 - x1;
		const dy = y2 - y1;
		const dist = Math.hypot(dx, dy) || 1;
		const lift = Math.min(160, dist * 0.35);
		// Control point: midpoint pushed "up" (perpendicular, towards -y).
		let nx = -dy / dist;
		let ny = dx / dist;
		if (ny > 0) {
			nx = -nx;
			ny = -ny;
		}
		const cx = (x1 + x2) / 2 + nx * lift;
		const cy = (y1 + y2) / 2 + ny * lift;
		return `M${x1.toFixed(1)},${y1.toFixed(1)} Q${cx.toFixed(1)},${cy.toFixed(1)} ${x2.toFixed(1)},${y2.toFixed(1)}`;
	}

	const DURATION = 2200;

	/** Animate `events` over `spreadMs` (oldest first). */
	export function play(events: MapEvent[], spreadMs = 8000) {
		if (reducedMotion || !events.length) return;
		const list = events.slice(0, 40).reverse();
		const step = list.length > 1 ? spreadMs / list.length : 0;
		const added: Arc[] = [];
		const hits: { id: number; delay: number; color: string }[] = [];
		list.forEach((e, i) => {
			const base = point(e.country?.code);
			if (!base) return;
			// Spread addresses of one country a little around its centre.
			const h = hash(e.ip);
			const from: [number, number] = [base[0] + ((h % 13) - 6) * 1.6, base[1] + (((h >> 4) % 9) - 4) * 1.6];
			const color = e.color ?? (e.kind === 'waf' ? '#ef5350' : '#ffb74d');
			const delay = Math.round(i * step);
			const id = nextId++;
			added.push({ id, d: arcPath(from, server), from, color, delay });
			hits.push({ id, delay: delay + DURATION * 0.85, color });
		});
		arcs = [...arcs, ...added];
		impacts = [...impacts, ...hits];
		const ids = new Set(added.map((a) => a.id));
		setTimeout(() => {
			arcs = arcs.filter((a) => !ids.has(a.id));
			impacts = impacts.filter((a) => !ids.has(a.id));
		}, spreadMs + DURATION + 800);
	}

	// ── Tooltip ───────────────────────────────────────────────────────
	let hover = $state<{ code: string; name: string; x: number; y: number } | null>(null);
	let wrap = $state<HTMLDivElement>();
	function onMove(e: MouseEvent, s: CountryShape) {
		if (!wrap) return;
		const r = wrap.getBoundingClientRect();
		hover = { code: s.code, name: s.name, x: e.clientX - r.left, y: e.clientY - r.top };
	}
	const hoverCount = $derived(hover ? counts[hover.code] : undefined);
</script>

<div bind:this={wrap} class="threat-map relative w-full select-none" role="img" aria-label={label}>
	<svg viewBox="0 0 {W} {H}" class="block h-auto w-full" preserveAspectRatio="xMidYMid meet">
		<defs>
			<radialGradient id="tm-glow">
				<stop offset="0%" stop-color={glow} stop-opacity="0.85" />
				<stop offset="45%" stop-color={glow} stop-opacity="0.35" />
				<stop offset="100%" stop-color={glow} stop-opacity="0" />
			</radialGradient>
			<radialGradient id="tm-server">
				<stop offset="0%" stop-color="#5fc7ea" stop-opacity="0.9" />
				<stop offset="100%" stop-color="#5fc7ea" stop-opacity="0" />
			</radialGradient>
			<filter id="tm-blur" x="-50%" y="-50%" width="200%" height="200%">
				<feGaussianBlur stdDeviation="1.6" />
			</filter>
		</defs>

		<path d={graticule} fill="none" stroke="#5fc7ea" stroke-opacity="0.07" stroke-width="0.6" />

		<g>
			{#each shapes as s (s.code + s.name)}
				{@const c = counts[s.code]}
				<path
					d={s.d}
					fill={c ? shade(intensity(c.events)) : '#132c55'}
					stroke={hover?.code === s.code && s.code ? '#e3f6fd' : '#0a1e40'}
					stroke-width={hover?.code === s.code && s.code ? 1.2 : 0.5}
					class="country"
					role="presentation"
					onmousemove={(e) => onMove(e, s)}
					onmouseleave={() => (hover = null)}
				/>
			{/each}
		</g>

		<!-- Hot spots: size and glow by attempts -->
		<g class="pointer-events-none">
			{#each hotspots as h (h.code)}
				{@const t = intensity(h.events)}
				<circle cx={h.p[0]} cy={h.p[1]} r={6 + t * 22} fill="url(#tm-glow)" opacity={0.25 + t * 0.6} />
				<circle cx={h.p[0]} cy={h.p[1]} r={1.6 + t * 2.4} fill={pulseAll ? '#e8fff3' : '#ffd2c2'} class:pulse={!reducedMotion && (pulseAll || t > 0.35)} />
			{/each}
		</g>

		<!-- Arcs -->
		<g class="pointer-events-none" fill="none">
			{#each arcs as a (a.id)}
				<path d={a.d} stroke={a.color} stroke-width="5" stroke-opacity="0.35" filter="url(#tm-blur)" pathLength="1" class="arc" style="animation-delay:{a.delay}ms" />
				<path d={a.d} stroke={a.color} stroke-width="1.9" pathLength="1" class="arc" style="animation-delay:{a.delay}ms" />
				<circle cx={a.from[0]} cy={a.from[1]} r="3" fill={a.color} class="launch" style="animation-delay:{a.delay}ms" />
			{/each}
		</g>

		<!-- This server -->
		<g class="pointer-events-none">
			<circle cx={server[0]} cy={server[1]} r="26" fill="url(#tm-server)" opacity="0.5" />
			{#if !reducedMotion}
				<circle cx={server[0]} cy={server[1]} r="6" fill="none" stroke="#5fc7ea" stroke-width="1.5" class="ring" />
				<circle cx={server[0]} cy={server[1]} r="6" fill="none" stroke="#5fc7ea" stroke-width="1.5" class="ring" style="animation-delay:1.2s" />
			{/if}
			{#each impacts as im (im.id)}
				<circle cx={server[0]} cy={server[1]} r="5" fill="none" stroke={im.color} stroke-width="2" class="impact" style="animation-delay:{im.delay}ms" />
			{/each}
			<circle cx={server[0]} cy={server[1]} r="4.5" fill="#5fc7ea" stroke="#e3f6fd" stroke-width="1.5" />
		</g>
	</svg>

	{#if hover && hover.code}
		<div
			class="pointer-events-none absolute z-10 rounded-lg border border-white/10 bg-[#0b1d3d]/95 px-3 py-2 text-xs text-white shadow-xl backdrop-blur"
			style="left:{Math.min(hover.x + 14, (wrap?.clientWidth ?? 0) - 190)}px; top:{hover.y + 14}px"
		>
			<div class="flex items-center gap-2 font-medium">
				<CountryFlag code={hover.code} name={hover.name} class="text-base" />
				{hoverCount?.name ?? hover.name}
			</div>
			{#if hoverCount}
				<div class="mt-1 text-white/70">
					<span class="font-semibold text-white tabular-nums">{hoverCount.events.toLocaleString()}</span> {noun}
					from <span class="font-semibold text-white tabular-nums">{hoverCount.ips.toLocaleString()}</span>
					{hoverCount.ips === 1 ? ipNoun[0] : ipNoun[1]}
				</div>
			{:else}
				<div class="mt-1 text-white/50">{emptyText}</div>
			{/if}
		</div>
	{/if}

	<div class="pointer-events-none absolute bottom-2 left-3 flex items-center gap-2 text-[10px] uppercase tracking-wider text-white/50">
		<span>Fewer</span>
		<span class="h-1.5 w-24 rounded-full" style="background: linear-gradient(90deg, {stops.join(',')})"></span>
		<span>More</span>
		{#if legend}
			{@render legend()}
		{:else}
			<span class="ml-3 inline-flex items-center gap-1"><span class="h-2 w-2 rounded-full bg-[#ffb74d]"></span>Firewall</span>
			<span class="inline-flex items-center gap-1"><span class="h-2 w-2 rounded-full bg-[#ef5350]"></span>WAF</span>
		{/if}
		<span class="inline-flex items-center gap-1"><span class="h-2 w-2 rounded-full bg-[#5fc7ea]"></span>This server</span>
	</div>
</div>

<style>
	.country {
		transition: fill 0.6s ease;
	}
	.arc {
		stroke-dasharray: 0.22 1.3;
		stroke-dashoffset: 0.22;
		stroke-linecap: round;
		opacity: 0;
		animation: tm-arc 2.2s cubic-bezier(0.45, 0, 0.25, 1) forwards;
	}
	@keyframes tm-arc {
		0% {
			stroke-dashoffset: 0.22;
			opacity: 0;
		}
		8% {
			opacity: 1;
		}
		85% {
			opacity: 1;
		}
		100% {
			stroke-dashoffset: -1.05;
			opacity: 0;
		}
	}
	.launch {
		opacity: 0;
		transform-box: fill-box;
		transform-origin: center;
		animation: tm-launch 0.9s ease-out forwards;
	}
	@keyframes tm-launch {
		0% {
			opacity: 0.95;
			transform: scale(0.6);
		}
		100% {
			opacity: 0;
			transform: scale(2.6);
		}
	}
	.impact {
		opacity: 0;
		transform-box: fill-box;
		transform-origin: center;
		animation: tm-impact 1s ease-out forwards;
	}
	@keyframes tm-impact {
		0% {
			opacity: 0.9;
			transform: scale(1);
		}
		100% {
			opacity: 0;
			transform: scale(5);
		}
	}
	.ring {
		transform-box: fill-box;
		transform-origin: center;
		animation: tm-ring 2.4s ease-out infinite;
	}
	@keyframes tm-ring {
		0% {
			opacity: 0.8;
			transform: scale(1);
		}
		100% {
			opacity: 0;
			transform: scale(4.5);
		}
	}
	.pulse {
		transform-box: fill-box;
		transform-origin: center;
		animation: tm-pulse 2s ease-in-out infinite;
	}
	@keyframes tm-pulse {
		50% {
			transform: scale(1.8);
			opacity: 0.6;
		}
	}
</style>
