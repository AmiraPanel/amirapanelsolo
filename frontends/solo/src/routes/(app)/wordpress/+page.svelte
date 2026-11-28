<script lang="ts">
	// WordPress: every WordPress site on the server (ported from Amira Pro's
	// "All sites" overview). Built for owners with many sites: search, a
	// domain and a security filter, sorting, and rows shown 50 at a time. The
	// list comes from the database only (version and last security check), so
	// it opens instantly; each site's own page (WP Toolkit) talks to WordPress.
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		ArrowUpCircle,
		Blocks,
		CircleAlert,
		ExternalLink,
		Loader2,
		LogIn,
		Plus,
		RefreshCw,
		ScanSearch,
		Settings2,
		ShieldCheck,
		Trash2,
		TriangleAlert
	} from '@lucide/svelte';
	import { domainsApi } from '$lib/api/domains';
	import { wordpressApi } from '$lib/api/wordpress';
	import { IS_COMMUNITY } from '$lib/edition';
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import type { Domain, InstallWordPressRequest, WpListSite } from '$lib/types';
	import { relativeTime } from '$lib/utils/format';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import PasswordInput from '$lib/components/common/password-input.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Select from '$lib/components/ui/select';

	const PAGE_SIZE = 50;

	// ── Data ───────────────────────────────────────────────────────────
	let domains = $state<Domain[]>([]);
	let sites = $state<WpListSite[]>([]);
	/** Solo Full: the WordPress Security overview is available. */
	let full = $state(false);
	let loading = $state(true);
	let loadError = $state<string | null>(null);

	// ── Filters ────────────────────────────────────────────────────────
	type SecurityFilter = 'all' | 'danger' | 'warning' | 'ok' | 'unchecked' | 'updates';
	const SECURITY_LABELS: Record<SecurityFilter, string> = {
		all: 'Any security status',
		danger: 'At risk',
		warning: 'Warnings',
		ok: 'OK',
		unchecked: 'Not checked yet',
		updates: 'Updates waiting'
	};
	type SortKey = 'name' | 'risk' | 'updates' | 'newest' | 'version';
	const SORT_LABELS: Record<SortKey, string> = {
		name: 'Name (A–Z)',
		risk: 'Most problems first',
		updates: 'Most updates first',
		newest: 'Newest first',
		version: 'Oldest WordPress first'
	};
	let search = $state('');
	let domainFilter = $state('all');
	let securityFilter = $state<SecurityFilter>('all');
	let sortKey = $state<SortKey>('name');
	let shown = $state(PAGE_SIZE);

	// ── Actions state ──────────────────────────────────────────────────
	let detecting = $state(false);
	let updatingIds = $state<Set<string>>(new Set());
	let loggingIn = $state<string | null>(null);
	let deleteOpen = $state(false);
	let toDelete = $state<WpListSite | null>(null);

	// Install dialog
	let installOpen = $state(false);
	let installLoading = $state(false);
	let installDomainId = $state('');
	let installTitle = $state('');
	let installAdminUser = $state('');
	let installAdminPassword = $state('');
	let installAdminEmail = $state('');
	let installPath = $state('/');
	let installTablePrefix = $state('wp_');

	let installFormValid = $derived(
		!!installDomainId &&
			installTitle.trim().length > 0 &&
			installAdminUser.trim().length > 0 &&
			installAdminPassword.length >= 8 &&
			installAdminEmail.trim().includes('@')
	);

	// ── Derived ────────────────────────────────────────────────────────
	function siteLabel(s: WpListSite): string {
		return `${s.domain}${s.path && s.path !== '/' ? s.path : ''}`;
	}

	function siteUrl(s: WpListSite): string {
		return `https://${s.domain}${s.path && s.path !== '/' ? s.path : '/'}`;
	}

	function updates(s: WpListSite): number {
		return (s.plugin_updates ?? 0) + (s.theme_updates ?? 0);
	}

	function matchesSecurity(s: WpListSite, f: SecurityFilter): boolean {
		const danger = s.danger ?? 0;
		const warning = s.warning ?? 0;
		switch (f) {
			case 'all':
				return true;
			case 'danger':
				return danger > 0;
			case 'warning':
				return danger === 0 && warning > 0;
			case 'ok':
				return !!s.scanned_at && !s.scan_error && danger === 0 && warning === 0;
			case 'unchecked':
				return !s.scanned_at;
			case 'updates':
				return updates(s) > 0;
		}
	}

	/** Compare WordPress versions ("7.1.10" > "7.1.9"); unknown sorts first. */
	function cmpVersion(a: string | null, b: string | null): number {
		const pa = (a ?? '').split(/[.-]/).map((n) => parseInt(n, 10) || 0);
		const pb = (b ?? '').split(/[.-]/).map((n) => parseInt(n, 10) || 0);
		for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
			const d = (pa[i] ?? 0) - (pb[i] ?? 0);
			if (d !== 0) return d;
		}
		return 0;
	}

	let filtered = $derived.by(() => {
		const q = search.trim().toLowerCase();
		const list = sites.filter(
			(s) =>
				(!q || siteLabel(s).toLowerCase().includes(q) || (s.version ?? '').includes(q)) &&
				(domainFilter === 'all' || s.domain_id === domainFilter) &&
				matchesSecurity(s, securityFilter)
		);
		const byName = (a: WpListSite, b: WpListSite) => siteLabel(a).localeCompare(siteLabel(b));
		const risk = (s: WpListSite) => (s.danger ?? 0) * 1000 + (s.warning ?? 0);
		return list.sort((a, b) => {
			switch (sortKey) {
				case 'risk':
					return risk(b) - risk(a) || byName(a, b);
				case 'updates':
					return updates(b) - updates(a) || byName(a, b);
				case 'newest':
					return b.installed_at.localeCompare(a.installed_at);
				case 'version':
					return cmpVersion(a.version, b.version) || byName(a, b);
				default:
					return byName(a, b);
			}
		});
	});
	let visible = $derived(filtered.slice(0, shown));
	let filtersActive = $derived(!!search.trim() || domainFilter !== 'all' || securityFilter !== 'all');
	let selectedDomain = $derived(domains.find((d) => d.id === domainFilter) ?? null);

	let summary = $derived({
		total: sites.length,
		danger: sites.filter((s) => (s.danger ?? 0) > 0).length,
		updates: sites.filter((s) => updates(s) > 0).length,
		unchecked: sites.filter((s) => !s.scanned_at).length
	});

	// Back to the first page when the filters change.
	$effect(() => {
		void search;
		void domainFilter;
		void securityFilter;
		void sortKey;
		shown = PAGE_SIZE;
	});

	// ── Loading ────────────────────────────────────────────────────────
	function errMsg(err: unknown, fallback: string): string {
		return err instanceof Error && err.message ? err.message : fallback;
	}

	async function load(quiet = false) {
		if (!quiet) loading = true;
		try {
			const [list, doms] = await Promise.all([wordpressApi.listAll(), domainsApi.listMine()]);
			sites = list.sites;
			full = list.full;
			domains = doms.sort((a, b) => a.domain.localeCompare(b.domain));
			loadError = null;
			if (domainFilter !== 'all' && !domains.some((d) => d.id === domainFilter)) domainFilter = 'all';
		} catch (err) {
			loadError = errMsg(err, 'Failed to load your WordPress sites');
			if (!quiet) toast.error(loadError);
		} finally {
			loading = false;
		}
	}

	onMount(() => load());

	// ── Actions ────────────────────────────────────────────────────────
	async function detect() {
		if (detecting) return;
		detecting = true;
		try {
			const { found } =
				domainFilter !== 'all' ? await wordpressApi.detectInstalls(domainFilter) : await wordpressApi.detectAll();
			if (found.length > 0) {
				toast.success(`Found ${found.length} WordPress site${found.length === 1 ? '' : 's'}`);
				await load(true);
			} else {
				toast.info('No other WordPress sites found');
			}
		} catch (err) {
			toast.error(errMsg(err, 'Failed to look for WordPress sites'));
		} finally {
			detecting = false;
		}
	}

	async function updateCore(s: WpListSite) {
		updatingIds = new Set([...updatingIds, s.id]);
		try {
			const updated = await wordpressApi.updateCore(s.domain_id, s.id);
			toast.success(`${siteLabel(s)} is on WordPress ${updated.version ?? 'the latest version'}`);
			await load(true);
		} catch (err) {
			toast.error(errMsg(err, 'Failed to update WordPress'));
		} finally {
			const next = new Set(updatingIds);
			next.delete(s.id);
			updatingIds = next;
		}
	}

	async function logIn(s: WpListSite) {
		if (loggingIn) return;
		// Open the tab inside the click so popup blockers allow it.
		const win = window.open('about:blank', '_blank');
		loggingIn = s.id;
		try {
			const { url } = await wordpressApi.login(s.id);
			if (win && !win.closed) {
				win.opener = null;
				win.location.href = url;
			} else {
				window.open(url, '_blank', 'noopener');
			}
		} catch (err) {
			win?.close();
			toast.error(errMsg(err, 'Could not log in to WordPress'));
		} finally {
			loggingIn = null;
		}
	}

	function askDelete(s: WpListSite) {
		toDelete = s;
		deleteOpen = true;
	}

	async function handleDelete() {
		const s = toDelete;
		if (!s) return;
		try {
			await wordpressApi.deleteInstall(s.domain_id, s.id);
			toast.success(`${siteLabel(s)} removed`);
			toDelete = null;
			load(true);
		} catch (err) {
			toast.error(errMsg(err, 'Failed to delete the WordPress site'));
			throw err;
		}
	}

	function openInstall() {
		installTitle = '';
		installAdminUser = '';
		installAdminPassword = '';
		installAdminEmail = '';
		installPath = '/';
		installTablePrefix = 'wp_';
		installDomainId = domainFilter !== 'all' ? domainFilter : domains.length === 1 ? domains[0].id : '';
		installOpen = true;
	}

	async function handleInstall() {
		if (!installFormValid) return;
		installLoading = true;
		try {
			const req: InstallWordPressRequest = {
				title: installTitle.trim(),
				admin_user: installAdminUser.trim(),
				admin_password: installAdminPassword,
				admin_email: installAdminEmail.trim(),
				path: installPath.trim() || '/',
				table_prefix: installTablePrefix.trim() || 'wp_'
			};
			await wordpressApi.install(installDomainId, req);
			toast.success('WordPress installed');
			installOpen = false;
			await load(true);
		} catch (err) {
			toast.error(errMsg(err, 'Failed to install WordPress'));
		} finally {
			installLoading = false;
		}
	}

	function clearFilters() {
		search = '';
		domainFilter = 'all';
		securityFilter = 'all';
	}

	const tone = {
		ok: 'border-green-600/30 bg-green-600/10 text-green-700 dark:text-green-400',
		warning: 'border-amber-600/30 bg-amber-600/10 text-amber-700 dark:text-amber-400',
		danger: 'border-red-600/30 bg-red-600/10 text-red-700 dark:text-red-400'
	};
</script>

<svelte:head>
	<title>{pageTitle('WordPress', $branding.panel_name)}</title>
</svelte:head>

<div class="min-w-0 space-y-6">
	<PageHeader title="WordPress" description="Every WordPress site on this server: install, log in, update and keep them secure.">
		{#snippet actions()}
			<div class="flex flex-wrap gap-2">
				{#if !IS_COMMUNITY}
					<Button variant="outline" href="/wordpress/security" data-testid="wp-security-overview">
						<ShieldCheck class="mr-2 h-4 w-4" />Security overview
					</Button>
				{/if}
				<Button variant="outline" onclick={detect} disabled={detecting || loading} title="Register WordPress sites the panel does not list yet (imported or copied by hand)">
					{#if detecting}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{:else}<ScanSearch class="mr-2 h-4 w-4" />{/if}
					Find existing sites
				</Button>
				<Button onclick={openInstall} disabled={loading}>
					<Plus class="mr-2 h-4 w-4" />New WordPress site
				</Button>
			</div>
		{/snippet}
	</PageHeader>

	{#if loading && sites.length === 0}
		<div class="space-y-4">
			<Skeleton class="h-10 w-full" />
			<Skeleton class="h-72 w-full" />
		</div>
	{:else if loadError && sites.length === 0}
		<div class="flex flex-col items-center gap-2 py-16 text-center">
			<CircleAlert class="h-10 w-10 text-muted-foreground" />
			<p class="font-medium">Could not load your WordPress sites</p>
			<p class="max-w-md text-sm text-muted-foreground">{loadError}</p>
			<Button class="mt-2" variant="outline" onclick={() => load()}>Try again</Button>
		</div>
	{:else if sites.length === 0}
		<Card.Root>
			<Card.Content>
				<EmptyState
					icon={Blocks}
					title="No WordPress sites yet"
					description={domains.length === 0
						? 'Add a domain first, then install WordPress on it in about 30 seconds.'
						: 'Install WordPress on one of your domains in about 30 seconds, or let the panel find sites that are already there.'}
				>
					{#snippet actions()}
						<div class="flex flex-wrap justify-center gap-2">
							{#if domains.length === 0}
								<Button href="/domains"><Plus class="mr-2 h-4 w-4" />Add a domain</Button>
							{:else}
								<Button onclick={openInstall}><Plus class="mr-2 h-4 w-4" />New WordPress site</Button>
								<Button variant="outline" onclick={detect} disabled={detecting}>
									{#if detecting}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{:else}<ScanSearch class="mr-2 h-4 w-4" />{/if}
									Find existing sites
								</Button>
							{/if}
						</div>
					{/snippet}
				</EmptyState>
			</Card.Content>
		</Card.Root>
	{:else}
		<!-- Summary -->
		<div class="grid grid-cols-2 gap-3 lg:grid-cols-4">
			<button type="button" class="rounded-lg border p-3 text-left transition-colors hover:bg-muted/50" onclick={clearFilters}>
				<p class="text-xs text-muted-foreground">Sites</p>
				<p class="text-2xl font-semibold tabular-nums">{summary.total}</p>
			</button>
			<button type="button" class="rounded-lg border p-3 text-left transition-colors hover:bg-muted/50" onclick={() => (securityFilter = 'danger')}>
				<p class="flex items-center gap-1 text-xs text-muted-foreground"><CircleAlert class="h-3.5 w-3.5 text-red-600 dark:text-red-400" />At risk</p>
				<p class="text-2xl font-semibold tabular-nums {summary.danger > 0 ? 'text-red-600 dark:text-red-400' : ''}">{summary.danger}</p>
			</button>
			<button type="button" class="rounded-lg border p-3 text-left transition-colors hover:bg-muted/50" onclick={() => (securityFilter = 'updates')}>
				<p class="text-xs text-muted-foreground">With updates waiting</p>
				<p class="text-2xl font-semibold tabular-nums">{summary.updates}</p>
			</button>
			<button type="button" class="rounded-lg border p-3 text-left transition-colors hover:bg-muted/50" onclick={() => (securityFilter = 'unchecked')}>
				<p class="text-xs text-muted-foreground">Not checked yet</p>
				<p class="text-2xl font-semibold tabular-nums">{summary.unchecked}</p>
			</button>
		</div>

		<Card.Root class="min-w-0">
			<Card.Header class="flex flex-col gap-3 space-y-0 sm:flex-row sm:items-start sm:justify-between">
				<div class="min-w-0 space-y-1.5">
					<Card.Title>All sites</Card.Title>
					<Card.Description>
						{#if full}
							Security comes from the daily scan of every site.
						{:else}
							Security shows each site's last check (open a site's Security tab to check it).
						{/if}
					</Card.Description>
				</div>
				<Button variant="outline" size="sm" class="shrink-0 self-start" onclick={() => load(true)} disabled={loading} aria-label="Refresh">
					<RefreshCw class="h-4 w-4" />
				</Button>
			</Card.Header>
			<Card.Content class="space-y-4">
				<!-- Filters -->
				<div class="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
					<Input placeholder="Search sites…" aria-label="Search sites" bind:value={search} />
					<Select.Root type="single" value={domainFilter} onValueChange={(v) => (domainFilter = v || 'all')}>
						<Select.Trigger class="w-full min-w-0" aria-label="Domain">
							<span class="truncate">{selectedDomain ? selectedDomain.domain : 'All sites'}</span>
						</Select.Trigger>
						<Select.Content>
							<Select.Item value="all">All sites</Select.Item>
							{#each domains as d (d.id)}
								<Select.Item value={d.id}>{d.domain}</Select.Item>
							{/each}
						</Select.Content>
					</Select.Root>
					<Select.Root type="single" value={securityFilter} onValueChange={(v) => (securityFilter = (v || 'all') as SecurityFilter)}>
						<Select.Trigger class="w-full min-w-0" aria-label="Security status">
							<span class="truncate">{SECURITY_LABELS[securityFilter]}</span>
						</Select.Trigger>
						<Select.Content>
							{#each Object.entries(SECURITY_LABELS) as [value, label] (value)}
								<Select.Item {value}>{label}</Select.Item>
							{/each}
						</Select.Content>
					</Select.Root>
					<Select.Root type="single" value={sortKey} onValueChange={(v) => (sortKey = (v || 'name') as SortKey)}>
						<Select.Trigger class="w-full min-w-0" aria-label="Sort">
							<span class="truncate">{SORT_LABELS[sortKey]}</span>
						</Select.Trigger>
						<Select.Content>
							{#each Object.entries(SORT_LABELS) as [value, label] (value)}
								<Select.Item {value}>{label}</Select.Item>
							{/each}
						</Select.Content>
					</Select.Root>
				</div>
				<div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-muted-foreground">
					<span>{filtered.length === sites.length ? `${sites.length} sites` : `${filtered.length} of ${sites.length} sites`}</span>
					{#if filtersActive}
						<button type="button" class="underline hover:text-foreground" onclick={clearFilters}>Clear filters</button>
					{/if}
				</div>

				{#if filtered.length === 0}
					<EmptyState
						icon={Blocks}
						title={selectedDomain && !search.trim() && securityFilter === 'all' ? `No WordPress sites on ${selectedDomain.domain}` : 'No sites match these filters'}
						description={selectedDomain && !search.trim() && securityFilter === 'all' ? 'Install WordPress here, or look for a site that is already on this domain.' : ''}
					>
						{#snippet actions()}
							{#if selectedDomain && !search.trim() && securityFilter === 'all'}
								<div class="flex flex-wrap justify-center gap-2">
									<Button onclick={openInstall}><Plus class="mr-2 h-4 w-4" />Install WordPress</Button>
									<Button variant="outline" onclick={detect} disabled={detecting}>
										{#if detecting}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{:else}<ScanSearch class="mr-2 h-4 w-4" />{/if}
										Find a site here
									</Button>
								</div>
							{:else}
								<Button variant="outline" onclick={clearFilters}>Clear filters</Button>
							{/if}
						{/snippet}
					</EmptyState>
				{:else}
					<div class="overflow-x-auto rounded-md border">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head class="min-w-[180px]">Site</Table.Head>
									<Table.Head>WordPress</Table.Head>
									<Table.Head>Security</Table.Head>
									<Table.Head class="hidden md:table-cell">Updates</Table.Head>
									<Table.Head class="hidden lg:table-cell">Installed</Table.Head>
									<Table.Head class="text-right">Actions</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each visible as s (s.id)}
									<Table.Row>
										<Table.Cell class="whitespace-normal">
											<div class="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
												<a href="/wordpress/{s.id}" class="font-medium break-all hover:underline">{siteLabel(s)}</a>
												{#if s.is_staging}<Badge variant="secondary">Staging</Badge>{/if}
												{#if s.job_status === 'running'}
													<Badge variant="outline" class="gap-1"><Loader2 class="h-3 w-3 animate-spin" />Busy</Badge>
												{:else if s.status && s.status !== 'active'}
													<Badge variant="secondary">{s.status}</Badge>
												{/if}
											</div>
											<a href={siteUrl(s)} target="_blank" rel="noopener noreferrer" class="inline-flex items-center gap-1 text-xs text-muted-foreground break-all hover:text-foreground hover:underline">
												Open site<ExternalLink class="h-3 w-3" />
											</a>
										</Table.Cell>
										<Table.Cell class="text-sm whitespace-nowrap">{s.version ?? '—'}</Table.Cell>
										<Table.Cell class="whitespace-nowrap">
											{#if s.scan_error}
												<span class="inline-flex items-center gap-1 text-sm text-red-600 dark:text-red-400" title={s.scan_error}>
													<CircleAlert class="h-3.5 w-3.5" />Check failed
												</span>
											{:else if !s.scanned_at}
												<span class="text-sm text-muted-foreground">Not checked</span>
											{:else if (s.danger ?? 0) > 0}
												<a href="/wordpress/{s.id}?tab=security"><Badge variant="outline" class={tone.danger}>{s.danger} at risk</Badge></a>
											{:else if (s.warning ?? 0) > 0}
												<a href="/wordpress/{s.id}?tab=security">
													<Badge variant="outline" class={tone.warning}><TriangleAlert class="mr-1 h-3 w-3" />{s.warning} warning{s.warning === 1 ? '' : 's'}</Badge>
												</a>
											{:else}
												<Badge variant="outline" class={tone.ok}>OK</Badge>
											{/if}
											{#if s.scanned_at}
												<div class="text-xs text-muted-foreground" title={new Date(s.scanned_at).toLocaleString()}>{relativeTime(s.scanned_at)}</div>
											{/if}
										</Table.Cell>
										<Table.Cell class="hidden text-sm whitespace-nowrap md:table-cell">
											{#if !s.scanned_at}
												<span class="text-muted-foreground">—</span>
											{:else if updates(s) === 0}
												<span class="text-muted-foreground">Up to date</span>
											{:else}
												<a href="/wordpress/{s.id}?tab=plugins" class="text-amber-700 hover:underline dark:text-amber-400">
													{updates(s)} update{updates(s) === 1 ? '' : 's'}
												</a>
											{/if}
										</Table.Cell>
										<Table.Cell class="hidden text-sm whitespace-nowrap text-muted-foreground lg:table-cell">{relativeTime(s.installed_at)}</Table.Cell>
										<Table.Cell>
											<div class="flex items-center justify-end gap-1">
												<Button variant="outline" size="sm" href="/wordpress/{s.id}">
													<Settings2 class="mr-1 h-3.5 w-3.5" />Manage
												</Button>
												<Button variant="ghost" size="icon" class="h-8 w-8" title="Log in to wp-admin" disabled={loggingIn === s.id || s.job_status === 'running'} onclick={() => logIn(s)}>
													{#if loggingIn === s.id}<Loader2 class="h-3.5 w-3.5 animate-spin" />{:else}<LogIn class="h-3.5 w-3.5" />{/if}
													<span class="sr-only">Log in to {siteLabel(s)}</span>
												</Button>
												<Button variant="ghost" size="icon" class="h-8 w-8" title="Update WordPress core" disabled={updatingIds.has(s.id) || s.job_status === 'running'} onclick={() => updateCore(s)}>
													{#if updatingIds.has(s.id)}<Loader2 class="h-3.5 w-3.5 animate-spin" />{:else}<ArrowUpCircle class="h-3.5 w-3.5" />{/if}
													<span class="sr-only">Update WordPress on {siteLabel(s)}</span>
												</Button>
												<Button variant="ghost" size="icon" class="h-8 w-8 text-destructive hover:text-destructive" title="Delete" disabled={s.job_status === 'running'} onclick={() => askDelete(s)}>
													<Trash2 class="h-3.5 w-3.5" />
													<span class="sr-only">Delete {siteLabel(s)}</span>
												</Button>
											</div>
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
					{#if filtered.length > visible.length}
						<div class="flex justify-center">
							<Button variant="outline" onclick={() => (shown += PAGE_SIZE)}>
								Show {Math.min(PAGE_SIZE, filtered.length - visible.length)} more ({filtered.length - visible.length} left)
							</Button>
						</div>
					{/if}
				{/if}
			</Card.Content>
		</Card.Root>
	{/if}
</div>

<!-- Install WordPress -->
<Dialog.Root bind:open={installOpen}>
	<Dialog.Content class="max-h-[90vh] overflow-y-auto sm:max-w-[475px]">
		<Dialog.Header>
			<Dialog.Title>New WordPress site</Dialog.Title>
			<Dialog.Description>WordPress is installed with safe defaults (no PHP in uploads, no file editor, xmlrpc.php blocked).</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-4 py-2">
			<div class="grid gap-2">
				<Label>Domain</Label>
				<Select.Root type="single" value={installDomainId} onValueChange={(v) => (installDomainId = v ?? '')}>
					<Select.Trigger class="w-full min-w-0" aria-label="Domain for the new WordPress site">
						<span class="truncate">{domains.find((d) => d.id === installDomainId)?.domain ?? 'Choose a domain…'}</span>
					</Select.Trigger>
					<Select.Content>
						{#each domains as d (d.id)}
							<Select.Item value={d.id}>{d.domain}</Select.Item>
						{/each}
					</Select.Content>
				</Select.Root>
			</div>
			<div class="grid gap-2">
				<Label for="wp-title">Site title</Label>
				<Input id="wp-title" placeholder="My WordPress Site" bind:value={installTitle} disabled={installLoading} />
			</div>
			<div class="grid gap-2">
				<Label for="wp-admin-user">Admin username</Label>
				<Input id="wp-admin-user" placeholder="Not “admin”: bots try that first" bind:value={installAdminUser} disabled={installLoading} autocomplete="off" />
			</div>
			<div class="grid gap-2">
				<Label for="wp-admin-password">Admin password</Label>
				<PasswordInput id="wp-admin-password" placeholder="Minimum 8 characters" bind:value={installAdminPassword} disabled={installLoading} />
				{#if installAdminPassword.length > 0 && installAdminPassword.length < 8}
					<p class="text-xs text-destructive">Password must be at least 8 characters.</p>
				{/if}
			</div>
			<div class="grid gap-2">
				<Label for="wp-admin-email">Admin email</Label>
				<Input id="wp-admin-email" type="email" placeholder="you@example.com" bind:value={installAdminEmail} disabled={installLoading} />
			</div>
			<div class="grid grid-cols-2 gap-4">
				<div class="grid min-w-0 gap-2">
					<Label for="wp-path">Folder</Label>
					<Input id="wp-path" placeholder="/" bind:value={installPath} disabled={installLoading} />
				</div>
				<div class="grid min-w-0 gap-2">
					<Label for="wp-prefix">Table prefix</Label>
					<Input id="wp-prefix" placeholder="wp_" bind:value={installTablePrefix} disabled={installLoading} />
				</div>
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (installOpen = false)} disabled={installLoading}>Cancel</Button>
			<Button onclick={handleInstall} disabled={installLoading || !installFormValid}>
				{#if installLoading}<Loader2 class="mr-2 h-4 w-4 animate-spin" />Installing…{:else}Install{/if}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<ConfirmDialog
	bind:open={deleteOpen}
	title="Delete {toDelete ? siteLabel(toDelete) : 'this site'}?"
	description="This deletes the site's database and removes it from the panel. Its files stay on disk (delete them in Files if you no longer need them). This cannot be undone."
	confirmLabel="Delete"
	onConfirm={handleDelete}
/>
