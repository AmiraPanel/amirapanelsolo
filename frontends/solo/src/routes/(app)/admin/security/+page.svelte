<script lang="ts">
	import { IS_COMMUNITY } from '$lib/edition';
	import IpAddress from '$lib/components/security/ip-address.svelte';
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { securityApi } from '$lib/api/security';
	import type { SecurityDashboard, SecurityEvent } from '$lib/types';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import CheckupCard from '$lib/components/security/checkup-card.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Progress } from '$lib/components/ui/progress';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import {
		ShieldCheck,
		ShieldOff,
		Flame,
		Bug,
		Ban,
		Activity,
		AlertTriangle,
		RefreshCw,
		CheckCircle,
		XCircle,
		Archive,
		Radar,
		Bot,
		ArrowRight,
		HelpCircle,
		Check,
		CheckCheck,
		Bell
	} from '@lucide/svelte';

	let loading = $state(true);
	let dashboard = $state<SecurityDashboard | null>(null);
	let acking = $state<Set<number>>(new Set());
	let ackingAll = $state(false);

	// Plain names: the backend's catalogue (/security/events/types), loaded
	// with the page; these cover older rows and a failed load.
	let eventLabels = $state<Record<string, string>>({
		malware_detected: 'Malware found by a scheduled scan',
		rootkit_found: 'Rootkit scan warnings',
		rootkit_findings: 'Rootkit scan warnings',
		suspicious_process: 'Suspicious process',
		lynis_score_drop: 'Lynis hardening score dropped',
		rbl_listing: 'IP listed on a blocklist (RBL)',
		rbl_delisted: 'IP no longer on a blocklist',
		mail_login_attack: 'Password guessing on a mailbox',
		mail_shared_address: 'Shared mail address (office / mobile network)',
		mail_sending_abuse: 'Mailbox paused or bouncing a lot',
		cloudflare_lockdown_disabled: 'Cloudflare lockdown turned off',
		wp_security: 'WordPress site has a security problem',
		security_checkup: 'Security checkup found new problems',
		bot_scraping: 'A bot is copying a website (scraping)',
		bot_login_campaign: 'WordPress login attack on several websites',
		bot_impostor: 'Fake search engine crawlers',
		bot_auto_blocked: 'Addresses blocked automatically (Auto-protect)',
		outbound_abuse: 'An account attacks or scrapes other servers'
	});
	let loadError = $state('');

	/** A one-line summary of an event's details. */
	function summary(event: SecurityEvent): string {
		const d = (event.details ?? {}) as Record<string, unknown>;
		const list = (v: unknown) => (Array.isArray(v) ? v.join(', ') : '');
		switch (event.event_type) {
			case 'malware_detected':
				return `${list(d.new_infections) || 'infected files'} in ${d.scan_path ?? 'a scheduled scan'}`;
			case 'rootkit_found':
			case 'rootkit_findings':
				return `${d.warnings_count ?? '?'} warning(s) from ${d.scanner ?? 'the rootkit scanner'}`;
			case 'suspicious_process':
				return `${d.reason ?? ''} ${d.command ? `— ${String(d.command).slice(0, 80)}` : ''}`.trim();
			case 'lynis_score_drop':
				return `score ${d.previous_score ?? '?'} → ${d.current_score ?? '?'}`;
			case 'rbl_listing':
				return `${d.ip ?? event.ip_address ?? ''} listed on ${list(d.lists) || `${d.listed_count ?? '?'} list(s)`}`;
			case 'rbl_delisted':
				return `${d.ip ?? event.ip_address ?? ''} is clean again`;
			case 'cloudflare_lockdown_disabled':
				return `${d.domain ?? ''}: ${d.reason ?? ''}`;
			default: {
				if (typeof d.summary === 'string' && d.summary) return d.summary;
				if (typeof d.message === 'string' && d.message) return d.message;
				const first = Object.entries(d)
					.slice(0, 3)
					.map(([k, v]) => `${k}: ${typeof v === 'string' ? v : JSON.stringify(v)}`)
					.join(', ');
				return first.slice(0, 140);
			}
		}
	}

	async function acknowledge(id: number) {
		acking = new Set([...acking, id]);
		try {
			await securityApi.acknowledgeEvents([id]);
			await loadDashboard(false);
		} catch (err) {
			toast.error('Failed to acknowledge the event', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			const next = new Set(acking);
			next.delete(id);
			acking = next;
		}
	}

	async function acknowledgeAll() {
		ackingAll = true;
		try {
			const r = await securityApi.acknowledgeAllEvents();
			toast.success(`Acknowledged ${r.acknowledged} event(s)`);
			await loadDashboard(false);
		} catch (err) {
			toast.error('Failed to acknowledge events', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			ackingAll = false;
		}
	}

	async function loadDashboard(showSkeleton = true) {
		if (showSkeleton) loading = true;
		try {
			dashboard = await securityApi.dashboard();
			loadError = '';
		} catch (err) {
			loadError = err instanceof Error ? err.message : 'Unknown error';
			toast.error('Failed to load security dashboard', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadDashboard();
		securityApi
			.securityEventTypes()
			.then((r) => {
				const next = { ...eventLabels };
				for (const t of r.event_types) next[t.type] = t.label;
				eventLabels = next;
			})
			.catch(() => {
				// Keep the built-in labels.
			});
	});

	function severityColor(severity: string): string {
		switch (severity) {
			case 'critical':
				return 'bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/20';
			case 'high':
				return 'bg-orange-500/15 text-orange-700 dark:text-orange-400 border-orange-500/20';
			case 'medium':
				return 'bg-yellow-500/15 text-yellow-700 dark:text-yellow-400 border-yellow-500/20';
			default:
				return 'bg-blue-500/15 text-blue-700 dark:text-blue-400 border-blue-500/20';
		}
	}

	function lynisColor(score: number | null): string {
		if (score === null) return 'text-muted-foreground';
		if (score >= 80) return 'text-emerald-500';
		if (score >= 60) return 'text-yellow-500';
		return 'text-red-500';
	}

	function formatDate(dateStr: string): string {
		return new Date(dateStr).toLocaleString();
	}
</script>

<svelte:head>
	<title>{pageTitle('Security Dashboard', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Security Dashboard"
		description="Overview of server security status and recent events"
	>
		{#snippet actions()}
			<Button variant="outline" onclick={() => loadDashboard()} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	<!-- Security Checkup: score, findings, run now -->
	<CheckupCard />

	<!-- Where attacks come from, and what bots do -->
	<div class="grid gap-4 md:grid-cols-2">
		<a href="/admin/security/threat-map" class="group block min-w-0" data-testid="threat-map-link">
			<Card.Root class="h-full transition-colors group-hover:border-primary/40">
				<Card.Content class="flex items-start gap-3">
					<div class="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-sky-500/10 text-sky-500">
						<Radar class="h-5 w-5" />
					</div>
					<div class="min-w-0 flex-1">
						<div class="flex items-center gap-1 font-medium">
							Threat Map
							<ArrowRight class="h-4 w-4 opacity-0 transition-opacity group-hover:opacity-100" />
						</div>
						<p class="text-sm text-muted-foreground">
							Who is probing and attacking this server, from which country, live.
						</p>
					</div>
				</Card.Content>
			</Card.Root>
		</a>
		{#if !IS_COMMUNITY}
		<a href="/admin/security/bot-protection" class="group block min-w-0" data-testid="bot-activity-link">
			<Card.Root class="h-full transition-colors group-hover:border-primary/40">
				<Card.Content class="flex items-start gap-3">
					<div class="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-violet-500/10 text-violet-500">
						<Bot class="h-5 w-5" />
					</div>
					<div class="min-w-0 flex-1">
						<div class="flex items-center gap-1 font-medium">
							Bot Protection
							<ArrowRight class="h-4 w-4 opacity-0 transition-opacity group-hover:opacity-100" />
						</div>
						<p class="text-sm text-muted-foreground">
							Which bots visit each website and what they do; stop copying and attacks with one click.
						</p>
					</div>
				</Card.Content>
			</Card.Root>
		</a>
		{/if}
	</div>

	<!-- Summary Cards -->
	{#if loading}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
			{#each Array(6) as _, i (i)}
				<Card.Root>
					<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
						<Skeleton class="h-4 w-20" />
						<Skeleton class="h-4 w-4" />
					</Card.Header>
					<Card.Content>
						<Skeleton class="h-8 w-16" />
					</Card.Content>
				</Card.Root>
			{/each}
		</div>
	{:else if dashboard}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
			<!-- Threats Detected -->
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Threats (30 days)</Card.Title>
					<Bug class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					{@const threats = dashboard.virus_scans.recent_infections ?? dashboard.virus_scans.total_infections}
					<div class="text-2xl font-bold" class:text-red-500={threats > 0}>
						{threats}
					</div>
					<p class="text-xs text-muted-foreground">
						{#if dashboard.virus_scans.last_scan_at}
							last scan {formatDate(dashboard.virus_scans.last_scan_at)}
						{:else}
							no virus scan yet
						{/if}
					</p>
				</Card.Content>
			</Card.Root>

			<!-- Firewall -->
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Firewall</Card.Title>
					{#if dashboard.firewall.error}
						<HelpCircle class="h-4 w-4 text-yellow-500" />
					{:else if dashboard.firewall.active}
						<ShieldCheck class="h-4 w-4 text-emerald-500" />
					{:else}
						<ShieldOff class="h-4 w-4 text-red-500" />
					{/if}
				</Card.Header>
				<Card.Content>
					{#if dashboard.firewall.error}
						<Badge variant="secondary" title={dashboard.firewall.error}>Unknown</Badge>
					{:else if dashboard.firewall.active}
						<Badge class="bg-emerald-500/15 text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-400 border-emerald-500/20">
							Active
						</Badge>
					{:else}
						<Badge variant="destructive">Inactive</Badge>
					{/if}
					<p class="mt-1 text-xs text-muted-foreground">
						{dashboard.firewall.rules_count} rules
					</p>
				</Card.Content>
			</Card.Root>

			<!-- Fail2ban -->
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Fail2ban</Card.Title>
					<Ban class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					{#if dashboard.fail2ban.error}
						<Badge variant="secondary" title={dashboard.fail2ban.error}>Unknown</Badge>
						<p class="mt-1 text-xs text-muted-foreground">status unavailable</p>
					{:else}
						<div class="text-2xl font-bold">{dashboard.fail2ban.currently_banned}</div>
						<p class="text-xs text-muted-foreground">
							IPs banned ({dashboard.fail2ban.active_jails} jails)
						</p>
					{/if}
				</Card.Content>
			</Card.Root>

			<!-- Lynis Score -->
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Lynis Score</Card.Title>
					<Activity class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					{#if dashboard.lynis_score !== null}
						<div class="text-2xl font-bold {lynisColor(dashboard.lynis_score)}">
							{dashboard.lynis_score}
						</div>
						<Progress value={dashboard.lynis_score} max={100} class="mt-2 h-2" />
					{:else}
						<p class="text-sm text-muted-foreground">Not scanned</p>
					{/if}
				</Card.Content>
			</Card.Root>

			<!-- RBL Status -->
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">RBL Status</Card.Title>
					{#if dashboard.rbl_checked === false}
						<HelpCircle class="h-4 w-4 text-muted-foreground" />
					{:else if dashboard.rbl_listed}
						<XCircle class="h-4 w-4 text-red-500" />
					{:else}
						<CheckCircle class="h-4 w-4 text-emerald-500" />
					{/if}
				</Card.Header>
				<Card.Content>
					{#if dashboard.rbl_checked === false}
						<a href="/admin/security/rbl"><Badge variant="outline">Not checked yet</Badge></a>
					{:else if dashboard.rbl_listed}
						<a href="/admin/security/rbl"><Badge variant="destructive">Listed</Badge></a>
					{:else}
						<Badge class="bg-emerald-500/15 text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-400 border-emerald-500/20">
							Clean
						</Badge>
					{/if}
				</Card.Content>
			</Card.Root>

			<!-- Quarantine -->
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Quarantine</Card.Title>
					<Archive class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold">{dashboard.quarantine_count}</div>
					<p class="text-xs text-muted-foreground">files quarantined</p>
				</Card.Content>
			</Card.Root>
		</div>

		<!-- Recent Security Events -->
		<Card.Root>
			<Card.Header>
				<div class="flex flex-wrap items-start justify-between gap-2">
					<div>
						<Card.Title>Recent Security Events</Card.Title>
						<Card.Description>
							{#if (dashboard.unacknowledged_events ?? 0) > dashboard.recent_events.length}
								Newest {dashboard.recent_events.length} of {dashboard.unacknowledged_events} unacknowledged events
							{:else}
								Unacknowledged events across all systems
							{/if}
							{#if dashboard.pending_notifications > 0}
								· {dashboard.pending_notifications} notification(s) waiting to be sent
							{/if}
						</Card.Description>
					</div>
					<div class="flex gap-2">
						<Button variant="outline" size="sm" href="/admin/security/notifications">
							<Bell class="mr-1 h-4 w-4" />
							Notifications
						</Button>
						{#if dashboard.recent_events.length > 0}
							<Button variant="outline" size="sm" onclick={acknowledgeAll} disabled={ackingAll}>
								<CheckCheck class="mr-1 h-4 w-4" />
								Acknowledge all
							</Button>
						{/if}
					</div>
				</div>
			</Card.Header>
			<Card.Content>
				{#if dashboard.recent_events.length === 0}
					<p class="py-8 text-center text-sm text-muted-foreground">No unacknowledged security events</p>
				{:else}
					<div class="rounded-md border overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Time</Table.Head>
									<Table.Head>Event</Table.Head>
									<Table.Head>Severity</Table.Head>
									<Table.Head>IP</Table.Head>
									<Table.Head>Details</Table.Head>
									<Table.Head><span class="sr-only">Acknowledge</span></Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each dashboard.recent_events as event (event.id)}
									<Table.Row data-testid="security-event" data-event-type={event.event_type}>
										<Table.Cell class="text-sm text-muted-foreground whitespace-nowrap">
											{formatDate(event.created_at)}
										</Table.Cell>
										<Table.Cell class="font-medium whitespace-normal" data-event-type={event.event_type}>
											{eventLabels[event.event_type] ?? event.event_type.replace(/_/g, ' ')}
											<span class="block text-xs font-normal text-muted-foreground">{event.source}</span>
										</Table.Cell>
										<Table.Cell>
											<Badge class={severityColor(event.severity)}>
												{event.severity}
											</Badge>
										</Table.Cell>
										<Table.Cell class="font-mono text-xs">
											{#if event.ip_address}<IpAddress ip={event.ip_address} />{:else}--{/if}
										</Table.Cell>
										<Table.Cell class="min-w-[12rem] max-w-md text-sm text-muted-foreground">
											<span class="line-clamp-2" title={JSON.stringify(event.details ?? {})}>{summary(event)}</span>
										</Table.Cell>
										<Table.Cell>
											<Button
												variant="ghost"
												size="sm"
												disabled={acking.has(event.id) || ackingAll}
												onclick={() => acknowledge(event.id)}
											>
												<Check class="mr-1 h-4 w-4" />
												Acknowledge
											</Button>
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
				{/if}
			</Card.Content>
		</Card.Root>
	{:else if loadError}
		<Card.Root>
			<Card.Content class="flex flex-col items-center gap-3 py-10 text-center">
				<AlertTriangle class="h-6 w-6 text-yellow-500" />
				<p class="text-sm text-muted-foreground">The security overview could not be loaded: {loadError}</p>
				<Button variant="outline" size="sm" onclick={() => loadDashboard()}>Try again</Button>
			</Card.Content>
		</Card.Root>
	{/if}
</div>
