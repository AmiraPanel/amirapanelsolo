<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		Terminal,
		Code,
		Trash2,
		ExternalLink,
		Loader2,
		MonitorPlay
	} from '@lucide/svelte';
	import { terminalApi, codeServerBaseUrl } from '$lib/api/terminal';
	import type { TerminalSession } from '$lib/types';
	import { relativeTime } from '$lib/utils/format';
	import { auth } from '$lib/stores/auth';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';

	// ── State ──────────────────────────────────────────────────────────
	let sessions: TerminalSession[] = $state([]);
	let loading = $state(true);
	let creatingTerminal = $state(false);
	let creatingCodeServer = $state(false);
	// Why the last "New ..." click opened nothing (e.g. the session limit).
	let createError = $state('');

	// Plan permissions — admins always have access
	let canTerminal = $state(true);
	let canCodeserver = $state(true);

	$effect(() => {
		const unsub = auth.subscribe((state) => {
			if (state.user) {
				const isAdmin = state.user.role === 'admin';
				canTerminal = isAdmin || state.user.allow_terminal;
				canCodeserver = isAdmin || state.user.allow_codeserver;
			}
		});
		return unsub;
	});

	// Kill dialog
	let killDialogOpen = $state(false);
	let sessionToKill: TerminalSession | null = $state(null);

	// ── Data loading ───────────────────────────────────────────────────
	async function loadSessions() {
		loading = true;
		try {
			sessions = await terminalApi.listSessions();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load sessions');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadSessions();
	});

	// ── Create terminal ────────────────────────────────────────────────
	async function handleCreateTerminal() {
		creatingTerminal = true;
		createError = '';
		// Open the tab while the click still counts as a user action (a tab
		// opened after the request returns can be blocked as a pop-up, which
		// looked like "nothing happened"); it gets the terminal's address
		// once the session exists, or is closed again.
		const tab = window.open('', '_blank');
		if (tab) tab.opener = null;
		try {
			const session = await terminalApi.createTerminal();
			toast.success('Terminal session created — opening in new tab');
			await loadSessions();
			openSession(session, tab);
		} catch (err) {
			tab?.close();
			createError = err instanceof Error ? err.message : 'Failed to create terminal';
			toast.error(createError);
		} finally {
			creatingTerminal = false;
		}
	}

	// ── Create code server ─────────────────────────────────────────────
	async function handleCreateCodeServer() {
		creatingCodeServer = true;
		try {
			const session = await terminalApi.createCodeServer();
			toast.success('Code editor session created — opening in new tab');
			await loadSessions();
			openSession(session);
		} catch (err) {
			createError = err instanceof Error ? err.message : 'Failed to create code editor';
			toast.error(createError);
		} finally {
			creatingCodeServer = false;
		}
	}

	// ── Kill session ───────────────────────────────────────────────────
	function openKillDialog(session: TerminalSession) {
		sessionToKill = session;
		killDialogOpen = true;
	}

	async function handleKill() {
		if (!sessionToKill) return;

		try {
			await terminalApi.killSession(sessionToKill.id);
			toast.success('Session terminated');
			sessionToKill = null;
			await loadSessions();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to terminate session');
			// Rethrow so <ConfirmDialog> keeps the dialog open on failure —
			// it only closes when onConfirm resolves.
			throw err;
		}
	}

	// ── Open session ───────────────────────────────────────────────────
	function openSession(session: TerminalSession, tab: Window | null = null) {

		if (session.session_type === 'codeserver') {
			// code-server uses a standalone Nginx server block on port+1000
			// (cannot sub-path proxy due to absolute asset paths).
			// Nginx handles TLS using the panel SSL cert.
			// MiraServe variant: under the panel's own address, at a path
			// (code-server uses relative links, so a path works).
			const baseUrl = codeServerBaseUrl(session, window.location);
			const form = document.createElement('form');
			form.method = 'POST';
			form.action = `${baseUrl}/login`;
			form.target = '_blank';
			const input = document.createElement('input');
			input.type = 'hidden';
			input.name = 'password';
			input.value = session.session_token;
			form.appendChild(input);
			document.body.appendChild(form);
			form.submit();
			document.body.removeChild(form);
		} else {
			// ttyd is proxied through the panel vhost (works behind a
			// Cloudflare Tunnel). Nginx serves it with a CSP sandbox (opaque
			// origin); noopener keeps it from reaching this tab.
			const url = `${window.location.origin}/terminal/${session.port}/${session.session_token}/`;
			if (tab && !tab.closed) {
				tab.location.href = url;
			} else {
				window.open(url, '_blank', 'noopener');
			}
		}
	}

	function getSessionTypeLabel(sessionType: string): string {
		return sessionType === 'codeserver' ? 'Code Editor' : 'Terminal';
	}
</script>

<svelte:head>
	<title>Terminal & Code Editor - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<!-- Header -->
	<PageHeader title="Terminal & Code Editor" description="Browser-based terminal and VS Code editor.">
		{#snippet actions()}
			{#if canTerminal}
				<Button onclick={handleCreateTerminal} disabled={creatingTerminal}>
					{#if creatingTerminal}
						<Loader2 class="mr-2 h-4 w-4 animate-spin" />
						Creating...
					{:else}
						<Terminal class="mr-2 h-4 w-4" />
						New Terminal
					{/if}
				</Button>
			{/if}
			{#if canCodeserver}
				<Button variant="outline" onclick={handleCreateCodeServer} disabled={creatingCodeServer}>
					{#if creatingCodeServer}
						<Loader2 class="mr-2 h-4 w-4 animate-spin" />
						Creating...
					{:else}
						<Code class="mr-2 h-4 w-4" />
						New Code Editor
					{/if}
				</Button>
			{/if}
		{/snippet}
	</PageHeader>

	{#if createError}
		<div role="alert" class="rounded-md border border-destructive/50 bg-destructive/10 px-4 py-3 text-sm text-destructive">
			{createError}{#if /limit/i.test(createError)} — close a session below (Kill) to open a new one.{/if}
		</div>
	{/if}

	{#if loading}
		<!-- Loading skeletons -->
		<div class="space-y-4">
			<Skeleton class="h-12 w-full" />
			<Skeleton class="h-12 w-full" />
			<Skeleton class="h-12 w-full" />
		</div>
	{:else if sessions.length === 0}
		<EmptyState
			icon={MonitorPlay}
			title="No active sessions"
			description="Launch a terminal or code editor to get started."
		>
			{#snippet actions()}
				<div class="flex items-center gap-2">
					{#if canTerminal}
						<Button onclick={handleCreateTerminal} disabled={creatingTerminal}>
							{#if creatingTerminal}
								<Loader2 class="mr-2 h-4 w-4 animate-spin" />
								Creating...
							{:else}
								<Terminal class="mr-2 h-4 w-4" />
								New Terminal
							{/if}
						</Button>
					{/if}
					{#if canCodeserver}
						<Button variant="outline" onclick={handleCreateCodeServer} disabled={creatingCodeServer}>
							{#if creatingCodeServer}
								<Loader2 class="mr-2 h-4 w-4 animate-spin" />
								Creating...
							{:else}
								<Code class="mr-2 h-4 w-4" />
								New Code Editor
							{/if}
						</Button>
					{/if}
				</div>
			{/snippet}
		</EmptyState>
	{:else}
		<!-- Sessions table -->
		<Card.Root>
			<Card.Header>
				<Card.Title>Active Sessions</Card.Title>
				<Card.Description>
					Your running terminal and code editor sessions.
				</Card.Description>
			</Card.Header>
			<Card.Content>
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Type</Table.Head>
								<Table.Head>Port</Table.Head>
								<Table.Head>PID</Table.Head>
								<Table.Head>Status</Table.Head>
								<Table.Head>Created</Table.Head>
								<Table.Head>Expires</Table.Head>
								<Table.Head class="w-[120px]">Actions</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each sessions as session (session.id)}
								<Table.Row>
									<Table.Cell>
										{#if session.session_type === 'codeserver'}
											<Badge variant="outline" class="gap-1">
												<Code class="h-3 w-3" />
												Code Editor
											</Badge>
										{:else}
											<Badge variant="outline" class="gap-1">
												<Terminal class="h-3 w-3" />
												Terminal
											</Badge>
										{/if}
									</Table.Cell>
									<Table.Cell class="font-mono text-sm text-muted-foreground">
										{session.port}
									</Table.Cell>
									<Table.Cell class="font-mono text-sm text-muted-foreground">
										{session.pid ?? '---'}
									</Table.Cell>
									<Table.Cell>
										{#if session.status === 'active'}
											<Badge variant="default" class="bg-emerald-500/15 text-emerald-600 hover:bg-emerald-500/20 dark:text-emerald-400">
												Active
											</Badge>
										{:else}
											<Badge variant="secondary">
												{session.status ?? 'Unknown'}
											</Badge>
										{/if}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{session.created_at ? relativeTime(session.created_at) : '---'}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">
										{relativeTime(session.expires_at)}
									</Table.Cell>
									<Table.Cell>
										<div class="flex items-center gap-1">
											{#if session.status === 'active'}
												<Button
													variant="ghost"
													size="icon"
													class="h-8 w-8"
													title="Open {getSessionTypeLabel(session.session_type)}"
													onclick={() => openSession(session)}
												>
													<ExternalLink class="h-3.5 w-3.5" />
													<span class="sr-only">Open {getSessionTypeLabel(session.session_type)}</span>
												</Button>
											{/if}
											<Button
												variant="ghost"
												size="icon"
												class="h-8 w-8 text-destructive hover:text-destructive"
												title="Kill session"
												onclick={() => openKillDialog(session)}
											>
												<Trash2 class="h-3.5 w-3.5" />
												<span class="sr-only">Kill session</span>
											</Button>
										</div>
									</Table.Cell>
								</Table.Row>
							{/each}
						</Table.Body>
					</Table.Root>
				</div>
			</Card.Content>
		</Card.Root>
	{/if}

</div>

<!-- Kill Confirmation Dialog -->
<ConfirmDialog
	bind:open={killDialogOpen}
	title="Kill Session"
	description="Are you sure you want to terminate this {sessionToKill ? getSessionTypeLabel(sessionToKill.session_type).toLowerCase() : ''} session on port {sessionToKill?.port ?? ''}? Any unsaved work will be lost."
	confirmLabel="Kill"
	onConfirm={handleKill}
/>
