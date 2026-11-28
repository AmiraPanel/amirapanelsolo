<script lang="ts">
	import { onMount, onDestroy, tick } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { securityApi } from '$lib/api/security';
	import { geoip } from '$lib/stores/geoip.svelte';
	import { relativeTime } from '$lib/utils/format';
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import type { ThreatMap, ThreatEvent, ThreatAttacker } from '$lib/types';

	import PageHeader from '$lib/components/common/page-header.svelte';
	// The same map component as Pro's threat map (Analytics -> Live uses it too).
	import ThreatWorldMap, { countryList } from '$lib/components/analytics/world-map.svelte';
	import CountryFlag from '$lib/components/analytics/country-flag.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as AlertDialog from '$lib/components/ui/alert-dialog';
	import * as Dialog from '$lib/components/ui/dialog';
	import { Input } from '$lib/components/ui/input';
	import {
		Radar,
		ShieldBan,
		Globe,
		Crosshair,
		Lock,
		Pause,
		Play,
		Ban,
		Info,
		Loader2,
		MapPin,
		Pencil
	} from '@lucide/svelte';

	const RANGES = [
		{ hours: 1, label: '1 hour' },
		{ hours: 24, label: '24 hours' },
		{ hours: 168, label: '7 days' }
	];
	const POLL_MS = 10_000;
	const FEED_MAX = 60;

	// What a closed port usually is, for the feed ("port 23 (Telnet)").
	const SERVICES: Record<number, string> = {
		21: 'FTP',
		22: 'SSH',
		23: 'Telnet',
		25: 'SMTP',
		53: 'DNS',
		81: 'HTTP alt',
		111: 'RPC',
		135: 'Windows RPC',
		139: 'NetBIOS',
		161: 'SNMP',
		389: 'LDAP',
		445: 'SMB',
		465: 'SMTPS',
		502: 'Modbus',
		587: 'Submission',
		853: 'DNS over TLS',
		1080: 'SOCKS proxy',
		1433: 'MS SQL',
		1521: 'Oracle DB',
		1723: 'PPTP VPN',
		1883: 'MQTT',
		2082: 'cPanel',
		2083: 'cPanel SSL',
		2086: 'WHM',
		2087: 'WHM SSL',
		2095: 'Webmail',
		2096: 'Webmail SSL',
		2222: 'SSH alt',
		2375: 'Docker API',
		2376: 'Docker API',
		3306: 'MySQL',
		3389: 'Remote Desktop',
		5060: 'SIP',
		5432: 'PostgreSQL',
		5555: 'Android debug',
		5900: 'VNC',
		5984: 'CouchDB',
		6379: 'Redis',
		7547: 'Router admin',
		8000: 'HTTP alt',
		8080: 'HTTP proxy',
		8081: 'HTTP alt',
		8088: 'HTTP alt',
		8443: 'HTTPS alt',
		8888: 'HTTP alt',
		9000: 'Admin panel',
		9200: 'Elasticsearch',
		10000: 'Webmin',
		11211: 'Memcached',
		27017: 'MongoDB'
	};
	function portLabel(port: number | null, protocol?: string | null) {
		if (port == null) return protocol ?? 'connection';
		const svc = SERVICES[port];
		return svc ? `port ${port} · ${svc}` : `port ${port}`;
	}

	let hours = $state(24);
	let data = $state<ThreatMap | null>(null);
	let feed = $state<ThreatEvent[]>([]);
	let loading = $state(true);
	let live = $state(true);
	let lastEventAt: string | null = null;
	let timer: ReturnType<typeof setInterval> | null = null;
	let map = $state<ReturnType<typeof ThreatWorldMap> | null>(null);
	let reducedMotion = $state(false);
	let freshIds = $state(new Set<string>());
	let clock = $state(0);

	const counts = $derived(
		Object.fromEntries(
			(data?.countries ?? []).map((c) => [c.code, { events: c.events, ips: c.ips, name: c.name }])
		)
	);
	const topCountries = $derived((data?.countries ?? []).slice(0, 10));
	let showAllAttackers = $state(false);
	const attackers = $derived((data?.attackers ?? []).slice(0, showAllAttackers ? undefined : 12));
	const topMax = $derived(Math.max(1, ...topCountries.map((c) => c.events)));

	function eventKey(e: ThreatEvent) {
		return `${e.at}|${e.ip}|${e.port ?? ''}|${e.kind}`;
	}

	async function load(initial = false) {
		try {
			const res = await securityApi.threatMap(hours, initial ? undefined : (lastEventAt ?? undefined));
			data = res;
			// Other security pages then show these addresses' flags without asking again.
			geoip.remember([
				...res.attackers.map((a) => ({ ip: a.ip, country: a.country })),
				...res.events.map((e) => ({ ip: e.ip, country: e.country }))
			]);
			if (res.events.length) {
				lastEventAt = res.events[0].at;
				const known = new Set(feed.map(eventKey));
				const fresh = res.events.filter((e) => !known.has(eventKey(e)));
				feed = initial ? res.events.slice(0, FEED_MAX) : [...fresh, ...feed].slice(0, FEED_MAX);
				if (!initial) {
					freshIds = new Set(fresh.map(eventKey));
					map?.play(fresh, POLL_MS - 1500);
				} else {
					// A short replay of the latest events on arrival (once the
					// map, shown only with data, is mounted).
					await tick();
					map?.play(res.events.slice(0, 14), 6000);
				}
			}
		} catch (err) {
			if (initial) {
				toast.error('Failed to load the threat map', {
					description: err instanceof Error ? err.message : 'Unknown error'
				});
			}
		} finally {
			loading = false;
		}
	}

	function setRange(h: number) {
		if (h === hours) return;
		hours = h;
		loading = true;
		feed = [];
		lastEventAt = null;
		load(true);
	}

	function startPolling() {
		stopPolling();
		timer = setInterval(() => {
			clock++;
			if (live && document.visibilityState === 'visible') load();
		}, POLL_MS);
	}
	function stopPolling() {
		if (timer) clearInterval(timer);
		timer = null;
	}

	onMount(() => {
		reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
		load(true);
		startPolling();
	});
	onDestroy(stopPolling);

	// ── Block an address ─────────────────────────────────────────────
	let blockTarget = $state<ThreatAttacker | null>(null);
	let blocking = $state(false);
	let blocked = $state(new Set<string>());
	async function confirmBlock() {
		if (!blockTarget) return;
		blocking = true;
		const ip = blockTarget.ip;
		try {
			await securityApi.firewallAddRule({ action: 'deny', from: ip, comment: 'Blocked from the threat map' });
			blocked = new Set([...blocked, ip]);
			toast.success(`${ip} is blocked`, { description: 'Rule added at the top of the firewall.' });
			blockTarget = null;
		} catch (err) {
			toast.error(`Could not block ${ip}`, {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			blocking = false;
		}
	}

	// ── Where this server is ─────────────────────────────────────────
	let locationOpen = $state(false);
	let locationQuery = $state('');
	let savingLocation = $state(false);
	const locationMatches = $derived(
		countryList.filter((c) => c.name.toLowerCase().includes(locationQuery.trim().toLowerCase())).slice(0, 80)
	);
	async function saveLocation(country: { code: string; name: string } | null) {
		savingLocation = true;
		try {
			await securityApi.setThreatMapLocation(country);
			locationOpen = false;
			locationQuery = '';
			await load();
			toast.success(country ? `Server shown in ${country.name}` : 'Server location from its IP address');
		} catch (err) {
			toast.error('Could not save the location', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			savingLocation = false;
		}
	}

	function describe(e: ThreatEvent) {
		if (e.kind === 'waf') return e.message || 'Web attack blocked';
		return portLabel(e.port, e.protocol);
	}
</script>

<svelte:head>
	<title>{pageTitle('Threat Map', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Threat Map"
		description="Who is probing and attacking this server, and from where."
	>
		{#snippet actions()}
			<div class="flex flex-wrap items-center gap-2">
				<div class="inline-flex rounded-lg border bg-muted/40 p-0.5">
					{#each RANGES as r (r.hours)}
						<button
							type="button"
							class="rounded-md px-3 py-1.5 text-sm transition-colors {hours === r.hours
								? 'bg-background font-medium shadow-sm'
								: 'text-muted-foreground hover:text-foreground'}"
							onclick={() => setRange(r.hours)}
						>
							{r.label}
						</button>
					{/each}
				</div>
				<Button variant="outline" onclick={() => (live = !live)}>
					{#if live}
						<span class="relative mr-2 flex h-2.5 w-2.5">
							<span class="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75"></span>
							<span class="relative inline-flex h-2.5 w-2.5 rounded-full bg-emerald-500"></span>
						</span>
						Live
						<Pause class="ml-2 h-3.5 w-3.5 opacity-60" />
					{:else}
						<Play class="mr-2 h-3.5 w-3.5" />
						Paused
					{/if}
				</Button>
			</div>
		{/snippet}
	</PageHeader>

	{#if data && !data.geoip.available}
		<div class="flex items-start gap-3 rounded-lg border border-amber-500/30 bg-amber-500/10 p-4 text-sm">
			<Info class="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
			<div>
				<p class="font-medium">Countries are not available yet</p>
				<p class="text-muted-foreground">
					The panel downloads the free DB-IP country database in the background (about 8 MB). Flags
					and the map fill in a few minutes after it arrives.
				</p>
			</div>
		</div>
	{/if}

	<!-- Totals -->
	<div class="grid grid-cols-2 gap-4 lg:grid-cols-4">
		{#each [
			{ label: 'Blocked attempts', value: data?.totals.events, icon: ShieldBan, tone: 'text-amber-500 bg-amber-500/10', hint: `${(data?.totals.firewall_blocks ?? 0).toLocaleString()} firewall · ${(data?.totals.waf_blocks ?? 0).toLocaleString()} WAF` },
			{ label: 'Attacking addresses', value: data?.totals.unique_ips, icon: Crosshair, tone: 'text-red-500 bg-red-500/10', hint: 'Distinct IPs' },
			{ label: 'Countries', value: data?.totals.countries, icon: Globe, tone: 'text-sky-500 bg-sky-500/10', hint: topCountries[0] ? `Most from ${topCountries[0].name}` : '—' },
			{ label: 'Banned now', value: data?.totals.banned_now, icon: Lock, tone: 'text-violet-500 bg-violet-500/10', hint: 'By fail2ban (logins)' }
		] as stat (stat.label)}
			<Card.Root>
				<Card.Content class="flex items-center gap-4 p-5">
					<div class="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl {stat.tone}">
						<stat.icon class="h-5 w-5" />
					</div>
					<div class="min-w-0">
						<p class="text-xs text-muted-foreground">{stat.label}</p>
						{#if loading && !data}
							<Skeleton class="mt-1 h-7 w-16" />
						{:else}
							<p class="text-2xl font-semibold tabular-nums">{(stat.value ?? 0).toLocaleString()}</p>
						{/if}
						<p class="truncate text-xs text-muted-foreground">{stat.hint}</p>
					</div>
				</Card.Content>
			</Card.Root>
		{/each}
	</div>

	<!-- Map + live feed -->
	<div class="grid gap-4 xl:grid-cols-3">
		<div class="relative overflow-hidden rounded-xl border border-[#1b3766] bg-[radial-gradient(ellipse_at_top,#12305e_0%,#0b1d3d_55%,#081631_100%)] xl:col-span-2">
			<div class="flex items-center justify-between px-4 pt-3 text-white">
				<div class="flex items-center gap-2 text-sm font-medium">
					<Radar class="h-4 w-4 text-[#5fc7ea]" />
					Blocked traffic by country
				</div>
				{#if data}
					<button
						type="button"
						class="group flex items-center gap-1.5 rounded-md px-2 py-1 text-xs text-white/60 transition-colors hover:bg-white/10 hover:text-white"
						onclick={() => (locationOpen = true)}
						title="Change where this server is shown"
					>
						<MapPin class="h-3.5 w-3.5 text-[#5fc7ea]" />
						This server:
						{#if data.server}
							<CountryFlag code={data.server.code} name={data.server.name} />
							{data.server.name}
						{:else}
							unknown
						{/if}
						<Pencil class="h-3 w-3 opacity-0 transition-opacity group-hover:opacity-100" />
					</button>
				{/if}
			</div>
			{#if loading && !data}
				<div class="flex aspect-[960/470] items-center justify-center">
					<Loader2 class="h-6 w-6 animate-spin text-white/40" />
				</div>
			{:else}
				<ThreatWorldMap bind:this={map} {counts} serverCode={data?.server?.code ?? null} {reducedMotion} />
			{/if}
		</div>

		<!-- The feed takes the map's height (and scrolls); on small screens its own. -->
		<div class="relative h-[32rem] xl:h-auto">
		<Card.Root class="absolute inset-0 flex flex-col">
			<Card.Header class="pb-3">
				<Card.Title class="flex items-center justify-between text-base">
					<span>Live activity</span>
					{#if live}
						<span class="text-xs font-normal text-muted-foreground">updates every 10 s</span>
					{/if}
				</Card.Title>
				<Card.Description>Newest blocked connections and web attacks</Card.Description>
			</Card.Header>
			<Card.Content class="min-h-0 flex-1 overflow-y-auto px-3 pb-3">
				{#if loading && !data}
					{#each Array(8) as _, i (i)}
						<Skeleton class="mb-2 h-11 w-full" />
					{/each}
				{:else if feed.length === 0}
					<p class="px-2 py-8 text-center text-sm text-muted-foreground">Nothing blocked in this period.</p>
				{:else}
					<ul class="space-y-1">
						{#each feed as e (eventKey(e))}
							<li
								class="flex items-start gap-3 rounded-lg px-2 py-2 transition-colors hover:bg-muted/60 {freshIds.has(eventKey(e)) ? 'feed-in' : ''}"
							>
								<span class="mt-0.5 w-6 text-center text-lg leading-none">
									{#if e.country}
										<CountryFlag code={e.country.code} name={e.country.name} />
									{:else}
										<Globe class="mx-auto h-4 w-4 text-muted-foreground" />
									{/if}
								</span>
								<div class="min-w-0 flex-1">
									<div class="flex items-center gap-2">
										<span class="truncate font-mono text-sm">{e.ip}</span>
										<Badge
											variant="outline"
											class="h-5 shrink-0 px-1.5 text-[10px] {e.kind === 'waf'
												? 'border-red-500/40 text-red-600 dark:text-red-400'
												: 'border-amber-500/40 text-amber-600 dark:text-amber-400'}"
										>
											{e.kind === 'waf' ? 'WAF' : 'Firewall'}
										</Badge>
									</div>
									<p class="truncate text-xs text-muted-foreground">
										{describe(e)}{e.domain ? ` · ${e.domain}` : ''}{e.country ? ` · ${e.country.name}` : ''}
									</p>
								</div>
								<span class="shrink-0 text-[11px] tabular-nums text-muted-foreground">
									{#key clock}{relativeTime(e.at)}{/key}
								</span>
							</li>
						{/each}
					</ul>
				{/if}
			</Card.Content>
		</Card.Root>
		</div>
	</div>

	<!-- Top countries + top attackers -->
	<div class="grid gap-4 xl:grid-cols-3">
		<Card.Root>
			<Card.Header class="pb-3">
				<Card.Title class="text-base">Top countries</Card.Title>
				<Card.Description>Blocked attempts in the last {RANGES.find((r) => r.hours === hours)?.label}</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-3">
				{#if loading && !data}
					{#each Array(6) as _, i (i)}
						<Skeleton class="h-8 w-full" />
					{/each}
				{:else if topCountries.length === 0}
					<p class="py-6 text-center text-sm text-muted-foreground">No data yet.</p>
				{:else}
					{#each topCountries as c, i (c.code)}
						<div>
							<div class="mb-1 flex items-center justify-between text-sm">
								<span class="flex min-w-0 items-center gap-2">
									<span class="w-4 text-right text-xs text-muted-foreground tabular-nums">{i + 1}</span>
									<CountryFlag code={c.code} name={c.name} class="text-base" />
									<span class="truncate">{c.name}</span>
								</span>
								<span class="shrink-0 tabular-nums text-muted-foreground">
									<span class="font-medium text-foreground">{c.events.toLocaleString()}</span>
									· {c.ips} IP{c.ips === 1 ? '' : 's'}
								</span>
							</div>
							<div class="ml-6 h-1.5 overflow-hidden rounded-full bg-muted">
								<div
									class="h-full rounded-full bg-gradient-to-r from-[#1565c0] via-[#5fc7ea] to-[#ef5350] transition-all duration-700"
									style="width: {Math.max(3, (c.events / topMax) * 100)}%"
								></div>
							</div>
						</div>
					{/each}
				{/if}
			</Card.Content>
		</Card.Root>

		<Card.Root class="xl:col-span-2">
			<Card.Header class="pb-3">
				<Card.Title class="text-base">Top attackers</Card.Title>
				<Card.Description>Addresses with the most blocked attempts, and those banned for failed logins</Card.Description>
			</Card.Header>
			<Card.Content class="px-0 pb-2">
				{#if loading && !data}
					<div class="space-y-2 px-6">
						{#each Array(6) as _, i (i)}
							<Skeleton class="h-9 w-full" />
						{/each}
					</div>
				{:else if (data?.attackers.length ?? 0) === 0}
					<p class="py-6 text-center text-sm text-muted-foreground">No attackers in this period.</p>
				{:else}
					<div class="overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head class="pl-6">Address</Table.Head>
									<Table.Head>Attempts</Table.Head>
									<Table.Head>What it tried</Table.Head>
									<Table.Head>Last seen</Table.Head>
									<Table.Head class="pr-6 text-right"><span class="sr-only">Actions</span></Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each attackers as a (a.ip)}
									<Table.Row>
										<Table.Cell class="pl-6">
											<div class="flex items-center gap-2">
												<span class="w-6 text-center text-lg leading-none">
													{#if a.country}
														<CountryFlag code={a.country.code} name={a.country.name} />
													{:else}
														<Globe class="mx-auto h-4 w-4 text-muted-foreground" />
													{/if}
												</span>
												<div class="min-w-0">
													<div class="font-mono text-sm">{a.ip}</div>
													<div class="text-xs text-muted-foreground">{a.country?.name ?? 'Unknown country'}</div>
												</div>
											</div>
										</Table.Cell>
										<Table.Cell class="tabular-nums">
											<span class="font-medium">{a.events.toLocaleString()}</span>
										</Table.Cell>
										<Table.Cell class="max-w-[22rem] whitespace-normal">
											<div class="flex flex-wrap items-center gap-1.5 text-xs">
												{#if a.port_count > 0}
													<Badge variant="outline" class="border-amber-500/40 text-amber-700 dark:text-amber-400">
														{a.port_count > 3
															? `Port scan · ${a.port_count} ports`
															: a.ports.map((p) => portLabel(p)).join(', ')}
													</Badge>
												{/if}
												{#if a.waf > 0}
													<Badge variant="outline" class="border-red-500/40 text-red-600 dark:text-red-400">
														Web attacks · {a.waf}{a.domains.length ? ` on ${a.domains.join(', ')}` : ''}
													</Badge>
												{/if}
												{#each a.banned_in as jail (jail)}
													<Badge variant="outline" class="border-violet-500/40 text-violet-600 dark:text-violet-400">
														Banned · {jail}
													</Badge>
												{/each}
											</div>
										</Table.Cell>
										<Table.Cell class="text-xs text-muted-foreground">
											{#key clock}{a.last_seen ? relativeTime(a.last_seen) : '—'}{/key}
										</Table.Cell>
										<Table.Cell class="pr-6 text-right">
											{#if blocked.has(a.ip)}
												<Badge variant="secondary">Blocked</Badge>
											{:else}
												<Button size="sm" variant="ghost" class="text-red-600 hover:text-red-600 dark:text-red-400" onclick={() => (blockTarget = a)} title="Block {a.ip}">
													<Ban class="h-3.5 w-3.5 2xl:mr-1.5" />
													<span class="hidden 2xl:inline">Block</span>
												</Button>
											{/if}
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
					{#if (data?.attackers.length ?? 0) > 12}
						<div class="px-6 pt-2">
							<Button variant="ghost" size="sm" class="w-full" onclick={() => (showAllAttackers = !showAllAttackers)}>
								{showAllAttackers ? 'Show fewer' : `Show all ${data?.attackers.length}`}
							</Button>
						</div>
					{/if}
				{/if}
			</Card.Content>
		</Card.Root>
	</div>

	<p class="text-xs text-muted-foreground">
		Firewall blocks on open ports (web, mail, SSH) are not counted: they are almost always late packets of
		normal connections. Countries are looked up on this server.
		{#if data?.geoip}
			<a href={data.geoip.attribution_url} target="_blank" rel="noopener noreferrer" class="underline underline-offset-2 hover:text-foreground">{data.geoip.attribution}</a>{data.geoip.edition ? ` (${data.geoip.edition})` : ''}.
		{/if}
	</p>
</div>

<Dialog.Root bind:open={locationOpen}>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>Where is this server?</Dialog.Title>
			<Dialog.Description>
				Attacks on the map point here. By default it is the country of the server's IP address, which
				can be wrong when a provider's addresses are registered in another country.
			</Dialog.Description>
		</Dialog.Header>
		<Input placeholder="Search countries…" bind:value={locationQuery} />
		<div class="max-h-72 overflow-y-auto rounded-md border">
			{#each locationMatches as c (c.code)}
				<button
					type="button"
					class="flex w-full items-center gap-2 px-3 py-2 text-left text-sm hover:bg-muted disabled:opacity-50 {data?.server?.code === c.code ? 'bg-muted font-medium' : ''}"
					disabled={savingLocation}
					onclick={() => saveLocation(c)}
				>
					<CountryFlag code={c.code} name={c.name} class="text-base" />
					{c.name}
				</button>
			{:else}
				<p class="px-3 py-6 text-center text-sm text-muted-foreground">No country matches.</p>
			{/each}
		</div>
		{#if data?.server_source === 'setting'}
			<Dialog.Footer>
				<Button variant="outline" disabled={savingLocation} onclick={() => saveLocation(null)}>
					Use the IP address's country
				</Button>
			</Dialog.Footer>
		{/if}
	</Dialog.Content>
</Dialog.Root>

<AlertDialog.Root open={!!blockTarget} onOpenChange={(o) => !o && (blockTarget = null)}>
	<AlertDialog.Content>
		<AlertDialog.Header>
			<AlertDialog.Title class="flex items-center gap-2">
				Block {blockTarget?.ip}?
			</AlertDialog.Title>
			<AlertDialog.Description>
				Adds a firewall rule that drops all traffic from this address
				{#if blockTarget?.country}(<CountryFlag code={blockTarget.country.code} name={blockTarget.country.name} /> {blockTarget.country.name}){/if},
				including websites and mail. You can remove it on the <a href="/firewall" class="underline underline-offset-2">Firewall</a> page.
			</AlertDialog.Description>
		</AlertDialog.Header>
		<AlertDialog.Footer>
			<AlertDialog.Cancel disabled={blocking}>Cancel</AlertDialog.Cancel>
			<AlertDialog.Action onclick={confirmBlock} disabled={blocking} class="bg-red-600 text-white hover:bg-red-700">
				{#if blocking}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{/if}
				Block address
			</AlertDialog.Action>
		</AlertDialog.Footer>
	</AlertDialog.Content>
</AlertDialog.Root>

<style>
	.feed-in {
		animation: feed-in 0.8s ease-out;
	}
	@keyframes feed-in {
		from {
			background-color: color-mix(in oklab, #ffb74d 22%, transparent);
			transform: translateY(-4px);
			opacity: 0;
		}
		to {
			transform: none;
			opacity: 1;
		}
	}
</style>
