<script lang="ts">
	import { onMount, onDestroy } from 'svelte';
	import { toast } from 'svelte-sonner';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Alert from '$lib/components/ui/alert';
	import * as Collapsible from '$lib/components/ui/collapsible';
	import {
		webServerSwitchApi,
		isSwitchRunning,
		type WebServerSwitchStatus,
		type SwitchJob
	} from '$lib/api/server';
	import { getWebServer, WEB_SERVER_EVENT, type WebServerInfo } from '$lib/stores/web-server';
	import { goto } from '$app/navigation';
	import { ApiRequestError } from '$lib/api/client';
	import {
		ArrowLeftRight,
		RefreshCw,
		Loader2,
		AlertTriangle,
		CheckCircle2,
		XCircle,
		Undo2,
		ChevronDown,
		Info
	} from '@lucide/svelte';

	/** How often the page asks while a switch runs. */
	const POLL_MS = 2500;
	/** After this long without an end the page says so (it keeps asking). */
	const STUCK_AFTER_S = 20 * 60;

	let status = $state<WebServerSwitchStatus | null>(null);
	/** MiraServe could not be asked what it supports (from the web-server answer). */
	let probeFailed = $state(false);
	$effect(() => {
		getWebServer(true)
			.then((i) => (probeFailed = i.server === 'miraserve' && !!i.probe_failed))
			.catch(() => {});
		const onInfo = (e: Event) => {
			const i = (e as CustomEvent<WebServerInfo>).detail;
			if (i) probeFailed = i.server === 'miraserve' && !!i.probe_failed;
		};
		window.addEventListener(WEB_SERVER_EVENT, onInfo);
		return () => window.removeEventListener(WEB_SERVER_EVENT, onInfo);
	});
	let loading = $state(true);
	let loadError = $state<string | null>(null);
	let refreshing = $state(false);
	let confirmOpen = $state(false);

	// While a switch runs: the page polls and tolerates failed requests (the
	// panel restarts in the middle of the switch).
	// `known`: `since` is the job's own start (else when this page began to follow).
	let following = $state<{ since: number; target: string; known: boolean } | null>(null);
	let failedPolls = $state(0);
	let waitedSeconds = $state(0);
	let pollTimer: ReturnType<typeof setTimeout> | null = null;
	/** The result of the switch this page followed (shown until the next refresh). */
	let finished = $state<SwitchJob | null>(null);
	let logOpen = $state(false);

	onMount(() => {
		load();
	});
	onDestroy(() => {
		if (pollTimer) clearTimeout(pollTimer);
	});

	async function load() {
		try {
			status = await webServerSwitchApi.status();
			loadError = null;
			// Only a job that is running gives the start (never a finished one's).
			if (status.running && !following) follow(status.target_label, status.last_job?.state === 'running' ? status.last_job.started_at : null);
		} catch (err) {
			// Only an administrator switches the web server: anyone else is
			// taken to the start page, not shown an error.
			if (err instanceof ApiRequestError && err.status === 403) {
				goto('/', { replaceState: true });
				return;
			}
			loadError = err instanceof Error ? err.message : 'Unknown error';
		} finally {
			loading = false;
		}
	}

	async function refresh() {
		refreshing = true;
		finished = null;
		await load();
		refreshing = false;
	}

	/** `startedAt`: when the job started (the counter then survives a reload). */
	function follow(target: string, startedAt: string | null = null) {
		const t = startedAt ? Date.parse(startedAt) : NaN;
		const known = Number.isFinite(t);
		following = { since: known ? Math.min(t, Date.now()) : Date.now(), target, known };
		failedPolls = 0;
		waitedSeconds = Math.max(0, Math.round((Date.now() - following.since) / 1000));
		finished = null;
		if (pollTimer) clearTimeout(pollTimer);
		pollTimer = setTimeout(poll, POLL_MS);
	}

	async function poll() {
		const f = following;
		if (!f) return;
		waitedSeconds = Math.round((Date.now() - f.since) / 1000);
		try {
			// A request can hang while the switch holds the panel still: give up
			// after a while and ask again.
			const now = await withTimeout(webServerSwitchApi.status(), 10_000);
			if (following !== f) return;
			status = now;
			failedPolls = 0;
			const job = now.last_job;
			// The running job's own start, once the panel knows it.
			if (!f.known && job?.state === 'running' && job.started_at) {
				const t = Date.parse(job.started_at);
				if (Number.isFinite(t)) {
					f.since = Math.min(t, Date.now());
					f.known = true;
					waitedSeconds = Math.max(0, Math.round((Date.now() - f.since) / 1000));
				}
			}
			if (!now.running && job && job.state !== 'running') {
				following = null;
				finished = job;
				logOpen = job.state !== 'switched';
				announce(job);
				// The panel greys features by its web server: ask again (the
				// layout's banner follows the answer).
				getWebServer(true).catch(() => {});
				return;
			}
			if (!now.running && now.job_interrupted) {
				following = null;
				finished = job;
				logOpen = true;
				getWebServer(true).catch(() => {});
				toast.error('The switch stopped without a result', { description: 'Look at the log below.' });
				return;
			}
		} catch {
			// The panel is restarting (or the proxy answers 502 meanwhile): keep asking.
			if (following !== f) return;
			failedPolls += 1;
		}
		pollTimer = setTimeout(poll, POLL_MS);
	}

	function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
		return new Promise<T>((resolve, reject) => {
			const t = setTimeout(() => reject(new Error('timed out')), ms);
			p.then(
				(v) => {
					clearTimeout(t);
					resolve(v);
				},
				(e) => {
					clearTimeout(t);
					reject(e);
				}
			);
		});
	}

	function announce(job: SwitchJob) {
		const msg = job.message ?? undefined;
		switch (job.state) {
			case 'switched':
				toast.success(`The web server is now ${label(job.target)}`, { description: msg });
				break;
			case 'rolled_back':
				toast.error('The switch failed and was rolled back', { description: 'Everything is as before.' });
				break;
			case 'refused':
				toast.error('The switch did not start', { description: msg });
				break;
			default:
				toast.error('The switch needs a look', { description: msg });
		}
	}

	function label(server: string | null | undefined): string {
		return server === 'miraserve' ? 'MiraServe' : server === 'nginx' ? 'Nginx' : 'unknown';
	}

	function formatDate(iso: string | null): string {
		return iso ? new Date(iso).toLocaleString() : '';
	}

	const blocking = $derived(status?.pre_check.filter((i) => i.blocks) ?? []);
	const stopsWorking = $derived(status?.pre_check.filter((i) => !i.blocks) ?? []);
	const stuck = $derived(!!following && waitedSeconds > STUCK_AFTER_S);

	async function openConfirm() {
		// Fresh pre-check for the dialog.
		try {
			status = await webServerSwitchApi.status();
		} catch {
			// The dialog opens with what the page has; the server checks again.
		}
		confirmOpen = true;
	}

	async function confirmSwitch() {
		if (!status) return;
		const target = status.target;
		try {
			await webServerSwitchApi.start(target);
			follow(status.target_label);
			getWebServer(true).catch(() => {});
		} catch (err) {
			if (isSwitchRunning(err)) {
				toast.info('A switch is already running', { description: 'This page follows it.' });
				// (The page's job may be an older, finished one: the poll takes the running one's start.)
				follow(status.target_label, null);
				return;
			}
			toast.error('The switch did not start', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
			throw err;
		}
	}

	const resultView = $derived.by(() => {
		const job = finished ?? status?.last_job ?? null;
		if (!job || job.state === 'running') return null;
		switch (job.state) {
			case 'switched':
				return { job, title: `Switched to ${label(job.target)}`, tone: 'ok' as const };
			case 'rolled_back':
				return { job, title: `The switch to ${label(job.target)} failed and was rolled back`, tone: 'undo' as const };
			case 'refused':
				return { job, title: `The switch to ${label(job.target)} did not start`, tone: 'refused' as const };
			default:
				return { job, title: `The switch to ${label(job.target)} needs a look`, tone: 'bad' as const };
		}
	});
</script>

<svelte:head>
	<title>Web Server - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Web Server"
		description="The program that serves your websites. You can switch between Nginx and MiraServe; the panel checks every site and puts everything back if something goes wrong."
	>
		{#snippet actions()}
			<Button variant="outline" onclick={refresh} disabled={refreshing || !!following}>
				<RefreshCw class="mr-2 h-4 w-4 {refreshing ? 'animate-spin' : ''}" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	{#if loading}
		<Skeleton class="h-56" />
	{:else if !status}
		<Alert.Root variant="destructive">
			<AlertTriangle class="h-4 w-4" />
			<Alert.Title>Could not load the web server status</Alert.Title>
			<Alert.Description>{loadError ?? 'Unknown error'}</Alert.Description>
		</Alert.Root>
	{:else}
		{#if following}
			<Card.Root data-testid="web-server-switching">
				<Card.Content class="flex flex-col items-center gap-3 py-10 text-center">
					<Loader2 class="h-10 w-10 animate-spin text-muted-foreground" />
					<p class="text-lg font-medium">Switching to {following.target}…</p>
					<p class="max-w-md text-sm text-muted-foreground">
						{failedPolls > 0
							? 'The panel is restarting. This page waits for it and continues by itself.'
							: 'Every site is prepared, switched and checked. This usually takes one to a few minutes; this page continues by itself.'}
						({waitedSeconds} s)
					</p>
					{#if stuck}
						<Alert.Root variant="destructive" class="max-w-lg text-left">
							<AlertTriangle class="h-4 w-4" />
							<Alert.Title>This takes longer than expected</Alert.Title>
							<Alert.Description>
								The page keeps waiting. Over SSH, `journalctl -u amira-webserver-switch` shows what the switch is
								doing.
							</Alert.Description>
						</Alert.Root>
					{/if}
				</Card.Content>
			</Card.Root>
		{/if}

		{#if probeFailed}
			<Alert.Root variant="destructive" data-testid="web-server-probe-failed">
				<AlertTriangle class="size-4" />
				<Alert.Title>MiraServe could not be asked what it supports</Alert.Title>
				<Alert.Description>
					The panel asks the installed MiraServe what it supports before it writes the web
					server's configuration, and that failed (is the temporary folder full?). No web server
					change is written until it answers: it is asked again every minute, and changes held
					back meanwhile are applied then. Certificate requests wait too.
				</Alert.Description>
			</Alert.Root>
		{/if}

		<Card.Root data-testid="web-server-card">
			<Card.Header>
				<Card.Title>Web server</Card.Title>
				<Card.Description>
					Your sites are served by
					<span class="font-medium text-foreground" data-testid="web-server-current">{status.current_label}</span>{#if status.current_version}&nbsp;<span data-testid="web-server-current-version">{status.current_version}</span>{/if}.
					A switch goes to {status.target_label}{#if status.target_version}&nbsp;<span data-testid="web-server-target-version">{status.target_version}</span>{:else if status.target === 'nginx'}&nbsp;(installed by the switch){/if}.
				</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-4">
				<p class="text-sm text-muted-foreground">
					{#if status.target === 'miraserve'}
						MiraServe is our own memory-safe web server, the default of new installs. Some Nginx features are not
						in it yet; the check below lists the ones this server uses.
					{:else}
						Nginx is the classic web server. Every panel feature works with it.
					{/if}
				</p>

				<p class="text-sm" data-testid="web-server-what-happens">{status.what_happens}</p>

				{#if status.not_available.length > 0}
					<p class="text-sm text-muted-foreground" data-testid="web-server-not-available">
						Not available with {status.target_label}: {status.not_available.join(', ')}.
					</p>
				{/if}

				{#if status.unavailable_reason && !following}
					<Alert.Root data-testid="web-server-unavailable">
						<Info class="h-4 w-4" />
						<Alert.Title>The switch cannot start now</Alert.Title>
						<Alert.Description>{status.unavailable_reason}</Alert.Description>
					</Alert.Root>
				{/if}

				{#if blocking.length > 0}
					<Alert.Root variant="destructive" data-testid="web-server-blocking">
						<AlertTriangle class="h-4 w-4" />
						<Alert.Title>{status.target_label} cannot serve these yet; the switch will refuse</Alert.Title>
						<Alert.Description>
							<ul class="mt-1 space-y-1">
								{#each blocking as item (item.key)}
									<li>
										<span class="font-medium">{item.title}</span>{#if item.uses.length > 0}: {item.uses.join(', ')}{/if}
									</li>
								{/each}
							</ul>
							<p class="mt-2">Remove or change them first, then switch.</p>
						</Alert.Description>
					</Alert.Root>
				{/if}

				{#if stopsWorking.length > 0}
					<div class="rounded-md border border-amber-500/50 p-3 text-sm" data-testid="web-server-stops-working">
						<p class="font-medium">These stop working on {status.target_label}:</p>
						<ul class="mt-1 list-disc space-y-1 pl-5">
							{#each stopsWorking as item (item.key)}
								<li>{item.title}{#if item.uses.length > 0}: {item.uses.join(', ')}{/if}</li>
							{/each}
						</ul>
						<p class="mt-2 text-muted-foreground">Their settings stay in the panel and work again on Nginx.</p>
					</div>
				{/if}

				<Button
					onclick={openConfirm}
					disabled={!status.available || !!following || blocking.length > 0}
					data-testid="web-server-switch"
				>
					<ArrowLeftRight class="mr-2 h-4 w-4" />
					Switch to {status.target_label}
				</Button>
			</Card.Content>
		</Card.Root>

		{#if resultView && !following}
			<Card.Root data-testid="web-server-result">
				<Card.Header>
					<Card.Title class="flex items-center gap-2">
						{#if resultView.tone === 'ok'}
							<CheckCircle2 class="h-5 w-5 text-green-600" />
						{:else if resultView.tone === 'undo'}
							<Undo2 class="h-5 w-5 text-amber-600" />
						{:else}
							<XCircle class="h-5 w-5 text-destructive" />
						{/if}
						{resultView.title}
					</Card.Title>
					<Card.Description>
						{#if resultView.job.finished_at}Finished {formatDate(resultView.job.finished_at)}.{/if}
						{#if resultView.tone === 'undo'}Everything is as it was before the switch.{/if}
						{#if resultView.tone === 'bad'}
							Not everything could be put back. The log says what is different; over SSH, run the switch command
							again or ask support.
						{/if}
					</Card.Description>
				</Card.Header>
				<Card.Content class="space-y-3">
					{#if resultView.job.message}
						<p class="text-sm" data-testid="web-server-result-message">{resultView.job.message}</p>
					{/if}
					{#if finished?.state === 'switched'}
						<div class="flex flex-wrap items-center gap-2 text-sm">
							<Badge variant="secondary">Some pages change with the web server</Badge>
							<Button variant="outline" size="sm" onclick={() => location.reload()}>Reload the page</Button>
						</div>
					{/if}
					{#if status.log.length > 0}
						<Collapsible.Root bind:open={logOpen}>
							<Collapsible.Trigger
								class="flex w-full items-center justify-between rounded-md border px-3 py-2 text-sm text-muted-foreground hover:bg-muted/50"
								data-testid="web-server-log-toggle"
							>
								<span>Log{status.log_truncated ? ' (the last lines)' : ''}</span>
								<ChevronDown class="h-4 w-4 shrink-0" />
							</Collapsible.Trigger>
							<Collapsible.Content class="pt-2">
								<pre
									class="max-h-96 overflow-auto rounded-md bg-muted p-3 font-mono text-xs whitespace-pre-wrap"
									data-testid="web-server-log">{status.log.join('\n')}</pre>
							</Collapsible.Content>
						</Collapsible.Root>
					{/if}
				</Card.Content>
			</Card.Root>
		{/if}
	{/if}
</div>

{#if status}
	<ConfirmDialog
		bind:open={confirmOpen}
		title="Switch to {status.target_label}?"
		description="Your sites stay up while {status.target_label} is prepared. Then they are down for a few seconds, and this panel restarts (it is away for up to a minute). Every site is checked afterwards; if anything is wrong, everything is put back automatically."
		confirmLabel="Switch to {status.target_label}"
		confirmDisabled={!status.available || blocking.length > 0}
		onConfirm={confirmSwitch}
	>
		<div class="space-y-3 text-sm" data-testid="web-server-confirm">
			{#if blocking.length > 0}
				<div class="rounded-md border border-destructive/50 p-3">
					<p class="font-medium text-destructive">The switch will refuse because of:</p>
					<ul class="list-disc pl-5">
						{#each blocking as item (item.key)}
							<li>{item.title}{#if item.uses.length > 0}: {item.uses.join(', ')}{/if}</li>
						{/each}
					</ul>
				</div>
			{/if}
			{#if stopsWorking.length > 0}
				<div class="rounded-md border border-amber-500/50 p-3">
					<p class="font-medium">These stop working on {status.target_label}:</p>
					<ul class="list-disc pl-5">
						{#each stopsWorking as item (item.key)}
							<li>{item.title}{#if item.uses.length > 0}: {item.uses.join(', ')}{/if}</li>
						{/each}
					</ul>
				</div>
			{/if}
			{#if status.not_available.length > 0}
				<p class="text-muted-foreground">
					Not available with {status.target_label} yet: {status.not_available.join(', ')}.
				</p>
			{/if}
		</div>
	</ConfirmDialog>
{/if}
