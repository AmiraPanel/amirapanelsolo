<script lang="ts">
	// WP Toolkit (ported from Amira Pro): everything for one WordPress site —
	// one-click wp-admin login, plugins, themes, security, hide from search
	// engines. Clone/staging, copy data and per-site backups are Solo Full
	// (overview.full): WpSiteTools and WpSiteBackups, which the Community
	// export replaces with counterparts that render nothing.
	import { onDestroy, untrack } from 'svelte';
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { toast } from 'svelte-sonner';
	import {
		ArrowLeft,
		ArrowUpCircle,
		Blocks,
		CircleAlert,
		CircleCheck,
		ExternalLink,
		EyeOff,
		Loader2,
		LogIn,
		Palette,
		Puzzle,
		Search,
		Trash2,
		X
	} from '@lucide/svelte';
	import { wordpressApi } from '$lib/api/wordpress';
	import { ApiRequestError } from '$lib/api/client';
	import type { WpJob, WpJobKind, WpOverview } from '$lib/types';
	import { relativeTime } from '$lib/utils/format';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import WpExtensionsTab from '$lib/components/wordpress/wp-extensions-tab.svelte';
	import WpSecurityTab from '$lib/components/wordpress/wp-security-tab.svelte';
	import WpSiteTools from '$lib/components/wordpress/wp-site-tools.svelte';
	import WpSiteBackups from '$lib/components/wordpress/wp-site-backups.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Switch } from '$lib/components/ui/switch';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Tabs from '$lib/components/ui/tabs';

	const POLL_MS = 3000;

	let wpId = $derived(page.params.id ?? '');

	let overview = $state<WpOverview | null>(null);
	let loading = $state(true);
	let loadError = $state<string | null>(null);
	let notFound = $state(false);

	/** Current or last toolkit job of this site. */
	let job = $state<WpJob | null>(null);
	/** started_at of a finished job the user closed the banner of. */
	let dismissedJob = $state<string | null>(null);

	// ?tab=plugins (from WordPress Security's "Update plugins") opens that tab.
	const TABS = ['dashboard', 'plugins', 'themes', 'security', 'backups'];
	let tab = $state(TABS.includes(page.url.searchParams.get('tab') ?? '') ? page.url.searchParams.get('tab')! : 'dashboard');
	/** Tabs opened so far: each loads its data on first visit only. */
	let visited = $state<Set<string>>(new Set([untrack(() => tab)]));
	$effect(() => {
		const t = tab;
		untrack(() => {
			if (!visited.has(t)) visited = new Set([...visited, t]);
		});
	});
	/** Bumped after a job ends so the tabs reload their lists. */
	let dataVersion = $state(0);

	let loggingIn = $state(false);
	let togglingSearch = $state(false);
	let updatingCore = $state(false);
	let deleteOpen = $state(false);

	let backupsTab = $state<ReturnType<typeof WpSiteBackups> | null>(null);

	let install = $derived(overview?.install ?? null);
	/** Solo Full extras: clone, copy data, per-site backups. */
	let full = $derived(!!overview?.full);
	let running = $derived(job?.status === 'running');
	// Backups is a Solo Full tab: ?tab=backups without it opens the Dashboard.
	$effect(() => {
		if (overview && !overview.full && tab === 'backups') untrack(() => (tab = 'dashboard'));
	});
	let siteLabel = $derived.by(() => {
		if (!overview) return '';
		const path = install?.path && install.path !== '/' ? install.path : '';
		return `${overview.domain}${path}`;
	});
	let showBanner = $derived(!!job && (job.status === 'running' || dismissedJob !== job.started_at));

	const jobNames: Record<WpJobKind, { running: string; done: string; failed: string }> = {
		clone: { running: 'Cloning the site…', done: 'Clone finished', failed: 'Clone failed' },
		copy_data: { running: 'Copying data…', done: 'Data copied', failed: 'Copying data failed' },
		backup: { running: 'Making a backup…', done: 'Backup finished', failed: 'Backup failed' },
		restore: { running: 'Restoring a backup…', done: 'Restore finished', failed: 'Restore failed' },
		update: { running: 'Updating plugins…', done: 'Plugins updated', failed: 'Updating plugins failed' }
	};

	function errMsg(err: unknown, fallback: string): string {
		return err instanceof Error && err.message ? err.message : fallback;
	}

	async function loadOverview(quiet = false) {
		const id = wpId;
		if (!quiet) loading = true;
		try {
			const ov = await wordpressApi.overview(id);
			if (id !== wpId) return;
			overview = ov;
			job = ov.job;
			loadError = null;
			notFound = false;
		} catch (err) {
			if (id !== wpId) return;
			notFound = err instanceof ApiRequestError && err.status === 404;
			loadError = errMsg(err, 'Failed to load this WordPress site');
			if (!quiet) toast.error(loadError);
			// The site may be half-built while a clone runs: still show its job.
			if (!notFound) {
				try {
					job = await wordpressApi.job(id);
				} catch {
					/* ignore */
				}
			}
		} finally {
			if (id === wpId) loading = false;
		}
	}

	// (Re)load whenever the route's install id changes (e.g. after a clone).
	// The first run keeps the tab from ?tab= (WordPress Security's "Update
	// plugins" opens Plugins); a later id change starts on the Dashboard.
	let loadedId: string | null = null;
	$effect(() => {
		const id = wpId;
		untrack(() => {
			overview = null;
			job = null;
			dismissedJob = null;
			if (loadedId !== null) {
				tab = 'dashboard';
				visited = new Set(['dashboard']);
			}
			loadedId = id;
			if (id) loadOverview();
		});
	});

	// ── Job polling ────────────────────────────────────────────────────
	let pollTimer: ReturnType<typeof setTimeout> | null = null;

	function stopPolling() {
		if (pollTimer) clearTimeout(pollTimer);
		pollTimer = null;
	}

	async function pollOnce() {
		const id = wpId;
		try {
			const next = await wordpressApi.job(id);
			if (id !== wpId) return;
			const wasRunning = job?.status === 'running';
			job = next;
			if (wasRunning && next && next.status !== 'running') onJobEnded(next);
		} catch {
			// Transient errors: keep polling.
		}
	}

	$effect(() => {
		if (running) {
			const schedule = () => {
				pollTimer = setTimeout(async () => {
					await pollOnce();
					if (job?.status === 'running') schedule();
				}, POLL_MS);
			};
			schedule();
			return stopPolling;
		}
	});

	onDestroy(stopPolling);

	function onJobEnded(j: WpJob) {
		const names = jobNames[j.kind];
		if (j.status === 'done') toast.success(j.message ? `${names.done}: ${j.message}` : names.done);
		else toast.error(j.message ? `${names.failed}: ${j.message}` : names.failed);
		dataVersion++;
		loadOverview(true);
		backupsTab?.load();
	}

	function startedJob(j: WpJob) {
		job = j;
		dismissedJob = null;
	}

	// ── Actions ────────────────────────────────────────────────────────
	async function handleLogin() {
		if (loggingIn) return;
		// Open the tab synchronously (inside the click) so popup blockers allow
		// it, then point it at the one-time link once we have it.
		const win = window.open('about:blank', '_blank');
		loggingIn = true;
		try {
			const { url } = await wordpressApi.login(wpId);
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
			loggingIn = false;
		}
	}

	async function toggleSearchEngines(visible: boolean) {
		if (!overview) return;
		const blocked = !visible;
		const previous = overview.search_engines_blocked;
		overview.search_engines_blocked = blocked;
		togglingSearch = true;
		try {
			const res = await wordpressApi.setSearchEngines(wpId, blocked);
			overview.search_engines_blocked = res.blocked;
			toast.success(
				res.blocked ? 'Search engines are now asked not to list this site' : 'Search engines can list this site again'
			);
		} catch (err) {
			overview.search_engines_blocked = previous;
			toast.error(errMsg(err, 'Failed to change the search engine setting'));
		} finally {
			togglingSearch = false;
		}
	}

	async function handleUpdateCore() {
		if (!install) return;
		updatingCore = true;
		try {
			await wordpressApi.updateCore(install.domain_id, install.id);
			toast.success('WordPress updated');
			await loadOverview(true);
		} catch (err) {
			toast.error(errMsg(err, 'Failed to update WordPress'));
		} finally {
			updatingCore = false;
		}
	}

	async function handleDelete() {
		if (!install) return;
		try {
			await wordpressApi.deleteInstall(install.domain_id, install.id);
			toast.success(`${siteLabel} deleted`);
			goto('/wordpress');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete the site');
			throw err;
		}
	}
</script>

<svelte:head>
	<title>{pageTitle(overview ? `${overview.site_title || siteLabel} - WordPress` : 'WordPress', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<Button variant="ghost" size="sm" href="/wordpress" class="-ml-2">
		<ArrowLeft class="mr-1 h-4 w-4" />All WordPress sites
	</Button>

	{#if loading && !overview}
		<div class="space-y-4">
			<div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
				<div class="space-y-2">
					<Skeleton class="h-8 w-64" />
					<Skeleton class="h-4 w-48" />
				</div>
				<Skeleton class="h-10 w-32" />
			</div>
			<Skeleton class="h-10 w-full max-w-lg" />
			<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
				{#each [1, 2, 3, 4] as n (n)}
					<Skeleton class="h-28 w-full" />
				{/each}
			</div>
		</div>
	{:else if !overview}
		{#if job?.status === 'running'}
			<Card.Root>
				<Card.Content class="flex items-center gap-3 py-6">
					<Loader2 class="h-5 w-5 animate-spin text-blue-600 dark:text-blue-400" />
					<div>
						<p class="font-medium">{jobNames[job.kind].running}</p>
						<p class="text-sm text-muted-foreground">
							{job.message ?? 'This site is being prepared. This page updates by itself.'}
						</p>
					</div>
				</Card.Content>
			</Card.Root>
		{:else}
			<EmptyState
				icon={Blocks}
				title={notFound ? 'WordPress site not found' : 'Could not load this WordPress site'}
				description={notFound ? 'It may have been deleted, or you do not have access to it.' : (loadError ?? '')}
			>
				{#snippet actions()}
					<div class="flex gap-2">
						<Button variant="outline" href="/wordpress">Back to WordPress</Button>
						{#if !notFound}<Button onclick={() => loadOverview()}>Try again</Button>{/if}
					</div>
				{/snippet}
			</EmptyState>
		{/if}
	{:else if install}
		<!-- Header -->
		<div class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
			<div class="min-w-0 space-y-1">
				<div class="flex flex-wrap items-center gap-2">
					<h1 class="truncate text-2xl font-bold tracking-tight">{overview.site_title || siteLabel}</h1>
					{#if install.is_staging}
						<Badge variant="outline" class="border-amber-600/30 bg-amber-600/10 text-amber-700 dark:text-amber-400">
							Staging
						</Badge>
					{/if}
				</div>
				<div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-muted-foreground">
					<a
						href={overview.url}
						target="_blank"
						rel="noopener noreferrer"
						class="inline-flex min-w-0 items-center gap-1 font-mono break-all hover:text-foreground hover:underline"
					>
						{overview.url.replace(/^https?:\/\//, '')}<ExternalLink class="h-3.5 w-3.5" />
					</a>
					{#if overview.version}<span>WordPress {overview.version}</span>{/if}
					{#if install.source_install_id}
						<a href="/wordpress/{install.source_install_id}" class="hover:text-foreground hover:underline">
							Cloned from another site
						</a>
					{/if}
				</div>
			</div>
			<div class="flex shrink-0 gap-2">
				<Button variant="outline" href={overview.url} target="_blank" rel="noopener noreferrer">
					<ExternalLink class="mr-2 h-4 w-4" />Open site
				</Button>
				<Button onclick={handleLogin} disabled={loggingIn}>
					{#if loggingIn}
						<Loader2 class="mr-2 h-4 w-4 animate-spin" />
					{:else}
						<LogIn class="mr-2 h-4 w-4" />
					{/if}
					Log in
				</Button>
			</div>
		</div>

		<!-- Job banner -->
		{#if showBanner && job}
			{@const names = jobNames[job.kind]}
			<div
				role="status"
				aria-live="polite"
				class="flex items-start gap-3 rounded-lg border p-4 {job.status === 'running'
					? 'border-blue-600/30 bg-blue-600/10'
					: job.status === 'done'
						? 'border-green-600/30 bg-green-600/10'
						: 'border-red-600/30 bg-red-600/10'}"
			>
				{#if job.status === 'running'}
					<Loader2 class="mt-0.5 h-5 w-5 shrink-0 animate-spin text-blue-600 dark:text-blue-400" />
				{:else if job.status === 'done'}
					<CircleCheck class="mt-0.5 h-5 w-5 shrink-0 text-green-600 dark:text-green-400" />
				{:else}
					<CircleAlert class="mt-0.5 h-5 w-5 shrink-0 text-red-600 dark:text-red-400" />
				{/if}
				<div class="min-w-0 flex-1">
					<p class="font-medium">{names[job.status]}</p>
					<p class="break-words text-sm text-muted-foreground">
						{#if job.message}{job.message}{:else if job.status === 'running'}This can take a few minutes. You can leave this page; it keeps running.{/if}
						{#if job.status === 'running'}
							<span class="whitespace-nowrap">(started {relativeTime(job.started_at)})</span>
						{:else if job.finished_at}
							<span class="whitespace-nowrap">({relativeTime(job.finished_at)})</span>
						{/if}
					</p>
					{#if job.status === 'running'}
						<p class="mt-1 text-xs text-muted-foreground">Changes to this site are paused until it finishes.</p>
					{/if}
				</div>
				{#if job.status !== 'running'}
					<Button
						variant="ghost"
						size="icon-sm"
						aria-label="Dismiss"
						onclick={() => (dismissedJob = job?.started_at ?? null)}
					>
						<X class="h-4 w-4" />
					</Button>
				{/if}
			</div>
		{/if}

		<Tabs.Root bind:value={tab}>
			<div class="overflow-x-auto">
				<Tabs.List>
					<Tabs.Trigger value="dashboard">Dashboard</Tabs.Trigger>
					<Tabs.Trigger value="plugins">
						Plugins
						{#if overview.plugins_updates > 0}
							<Badge class="ml-1.5 h-5 min-w-5 rounded-full bg-amber-500 px-1.5 text-white hover:bg-amber-500">
								{overview.plugins_updates}
							</Badge>
						{/if}
					</Tabs.Trigger>
					<Tabs.Trigger value="themes">
						Themes
						{#if overview.themes_updates > 0}
							<Badge class="ml-1.5 h-5 min-w-5 rounded-full bg-amber-500 px-1.5 text-white hover:bg-amber-500">
								{overview.themes_updates}
							</Badge>
						{/if}
					</Tabs.Trigger>
					<Tabs.Trigger value="security">Security</Tabs.Trigger>
					<WpSiteBackups part="trigger" {full} />
				</Tabs.List>
			</div>

			<!-- Dashboard -->
			<Tabs.Content value="dashboard" class="space-y-6">
				<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
					<Card.Root>
						<Card.Header class="pb-2">
							<Card.Description class="flex items-center gap-2"><Blocks class="h-4 w-4" />WordPress</Card.Description>
							<Card.Title class="text-2xl">{overview.version ?? '—'}</Card.Title>
						</Card.Header>
						<Card.Content>
							{#if overview.core_update}
								<div class="space-y-2">
									<p class="text-sm text-amber-700 dark:text-amber-400">Version {overview.core_update} is available.</p>
									<Button size="sm" variant="outline" onclick={handleUpdateCore} disabled={updatingCore || running}>
										{#if updatingCore}
											<Loader2 class="mr-1 h-3.5 w-3.5 animate-spin" />
										{:else}
											<ArrowUpCircle class="mr-1 h-3.5 w-3.5" />
										{/if}
										Update to {overview.core_update}
									</Button>
								</div>
							{:else}
								<p class="text-sm text-green-700 dark:text-green-400">Up to date</p>
							{/if}
						</Card.Content>
					</Card.Root>

					<Card.Root>
						<Card.Header class="pb-2">
							<Card.Description class="flex items-center gap-2"><Puzzle class="h-4 w-4" />Plugins</Card.Description>
							<Card.Title class="text-2xl">{overview.plugins_total}</Card.Title>
						</Card.Header>
						<Card.Content>
							{#if overview.plugins_updates > 0}
								<button
									type="button"
									class="text-sm text-amber-700 hover:underline dark:text-amber-400"
									onclick={() => (tab = 'plugins')}
								>
									{overview.plugins_updates} update{overview.plugins_updates === 1 ? '' : 's'} available
								</button>
							{:else}
								<p class="text-sm text-green-700 dark:text-green-400">All up to date</p>
							{/if}
						</Card.Content>
					</Card.Root>

					<Card.Root>
						<Card.Header class="pb-2">
							<Card.Description class="flex items-center gap-2"><Palette class="h-4 w-4" />Themes</Card.Description>
							<Card.Title class="text-2xl">{overview.themes_total}</Card.Title>
						</Card.Header>
						<Card.Content class="space-y-1">
							{#if overview.active_theme}
								<p class="truncate text-sm text-muted-foreground">Active: <span class="text-foreground">{overview.active_theme}</span></p>
							{/if}
							{#if overview.themes_updates > 0}
								<button
									type="button"
									class="text-sm text-amber-700 hover:underline dark:text-amber-400"
									onclick={() => (tab = 'themes')}
								>
									{overview.themes_updates} update{overview.themes_updates === 1 ? '' : 's'} available
								</button>
							{:else}
								<p class="text-sm text-green-700 dark:text-green-400">All up to date</p>
							{/if}
						</Card.Content>
					</Card.Root>

					<Card.Root>
						<Card.Header class="pb-2">
							<Card.Description class="flex items-center gap-2">
								{#if overview.search_engines_blocked}<EyeOff class="h-4 w-4" />{:else}<Search class="h-4 w-4" />{/if}
								Search engines
							</Card.Description>
							<Card.Title class="text-2xl">{overview.search_engines_blocked ? 'Hidden' : 'Visible'}</Card.Title>
						</Card.Header>
						<Card.Content class="space-y-2">
							<div class="flex items-center gap-2">
								<Switch
									id="wp-search-visible"
									checked={!overview.search_engines_blocked}
									onCheckedChange={toggleSearchEngines}
									disabled={togglingSearch || running}
								/>
								<Label for="wp-search-visible" class="text-sm font-normal">Let search engines list this site</Label>
							</div>
							<p class="text-xs text-muted-foreground">
								Turn off for staging or unfinished sites.
							</p>
						</Card.Content>
					</Card.Root>
				</div>

				<WpSiteTools
					{full}
					{wpId}
					{install}
					domain={overview.domain}
					{siteLabel}
					{running}
					onJobStarted={startedJob}
				/>

				<Card.Root>
					<Card.Header>
						<Card.Title>Details</Card.Title>
					</Card.Header>
					<Card.Content>
						<dl class="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
							<div>
								<dt class="text-muted-foreground">Admin user</dt>
								<dd class="font-mono">{install.admin_user ?? '—'}</dd>
							</div>
							<div>
								<dt class="text-muted-foreground">Admin email</dt>
								<dd class="break-all">{install.admin_email ?? '—'}</dd>
							</div>
							<div>
								<dt class="text-muted-foreground">Database</dt>
								<dd class="font-mono break-all">{install.db_name ?? '—'}</dd>
							</div>
							<div>
								<dt class="text-muted-foreground">Folder</dt>
								<dd class="font-mono break-all">{install.path ?? '/'}</dd>
							</div>
							<div>
								<dt class="text-muted-foreground">Installed</dt>
								<dd>{relativeTime(install.installed_at)}</dd>
							</div>
						</dl>
					</Card.Content>
				</Card.Root>

				<Card.Root class="border-destructive/40">
					<Card.Header>
						<Card.Title>Delete site</Card.Title>
						<Card.Description>
							Removes this WordPress site's database and takes it off the panel. Its files stay on
							disk, and the domain stays, so you can install something new on it or delete it under
							Domains.
						</Card.Description>
					</Card.Header>
					<Card.Content>
						<Button
							variant="destructive"
							disabled={running}
							onclick={() => (deleteOpen = true)}
							data-testid="wp-delete-site"
						>
							<Trash2 class="mr-2 size-4" />
							Delete site
						</Button>
					</Card.Content>
				</Card.Root>
			</Tabs.Content>

			{#key `${wpId}:${dataVersion}`}
				<Tabs.Content value="plugins">
					{#if visited.has('plugins')}
						<WpExtensionsTab {wpId} kind="plugins" locked={running} onChanged={() => loadOverview(true)} />
					{/if}
				</Tabs.Content>
				<Tabs.Content value="themes">
					{#if visited.has('themes')}
						<WpExtensionsTab {wpId} kind="themes" locked={running} onChanged={() => loadOverview(true)} />
					{/if}
				</Tabs.Content>
				<Tabs.Content value="security">
					{#if visited.has('security')}
						<WpSecurityTab {wpId} locked={running} onOpenPlugins={() => (tab = 'plugins')} />
					{/if}
				</Tabs.Content>
			{/key}
			<WpSiteBackups
				bind:this={backupsTab}
				part="content"
				{full}
				{wpId}
				visited={visited.has('backups')}
				locked={running}
				onJobStarted={startedJob}
			/>
		</Tabs.Root>

		<ConfirmDialog
			bind:open={deleteOpen}
			title="Delete {siteLabel}?"
			description="This deletes the database {install.db_name ?? ''} of the WordPress site at {overview.domain}{install.path && install.path !== '/' ? install.path : ''} and removes the site from the panel. Its files stay on disk (delete them in Files if you no longer need them). This cannot be undone."
			confirmLabel="Delete site"
			onConfirm={handleDelete}
		/>
	{/if}
</div>
