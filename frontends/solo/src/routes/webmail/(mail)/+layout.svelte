<script lang="ts">
	import type { Snippet } from 'svelte';
	import { onMount, untrack } from 'svelte';
	import { setMode } from 'mode-watcher';
	import { Loader2, MailWarning, RefreshCw } from '@lucide/svelte';
	import { Button } from '$lib/components/ui/button';
	import ComposeDialog from '$lib/components/webmail/compose-dialog.svelte';
	import ShortcutsDialog from '$lib/components/webmail/shortcuts-dialog.svelte';
	import { DEFAULT_SETTINGS, webmailApi, WebmailApiError } from '$lib/api/webmail';
	import { MailStore, provideMailStore } from '$lib/webmail/mail-store.svelte';
	import { connectMailboxEvents } from '$lib/webmail/events';

	let { children }: { children: Snippet } = $props();

	const store = provideMailStore(new MailStore());

	let phase = $state<'loading' | 'ready' | 'error'>('loading');
	let loadError = $state('');
	let stopEvents: (() => void) | null = null;
	let folderTimer: ReturnType<typeof setTimeout> | null = null;

	async function boot() {
		phase = 'loading';
		loadError = '';
		try {
			store.me = await webmailApi.me();
		} catch (err) {
			// 401 already redirected to the login page.
			if (err instanceof WebmailApiError && err.status === 401) return;
			loadError = err instanceof Error ? err.message : 'The mail server did not answer.';
			phase = 'error';
			return;
		}
		void resolveOpenedBy();
		const [settings] = await Promise.allSettled([webmailApi.getSettings(), store.loadFolders()]);
		if (settings.status === 'fulfilled' && settings.value) {
			store.settings = { ...DEFAULT_SETTINGS, ...settings.value };
		}
		store.settingsLoaded = true;
		phase = 'ready';

		stopEvents?.();
		// The stream opens with a snapshot of the INBOX unread count. On the
		// first connection that only repeats what boot just loaded: refreshing
		// the list for it fetched page 1 twice on every login. Reconnects (and
		// a snapshot that differs) still refresh — mail may have arrived.
		let firstSnapshot = true;
		stopEvents = connectMailboxEvents(
			(e) => {
				if (firstSnapshot) {
					firstSnapshot = false;
					const known = store.folder(e.folder) ?? (e.folder.toUpperCase() === 'INBOX' ? store.inbox : undefined);
					if (known && known.unread === e.unread) return;
				}
				store.setUnread(e.folder, e.unread);
				store.notifyChanged(e.folder);
				// Totals and quota follow shortly (one refresh per burst of events).
				if (folderTimer) clearTimeout(folderTimer);
				folderTimer = setTimeout(() => {
					void store.loadFolders();
					void store.refreshMe();
				}, 2500);
			},
			(s) => (store.liveStatus = s)
		);
	}

	/** Who opened this session from the panel: /auth/me when it says, else the sessions list. */
	async function resolveOpenedBy() {
		const me = store.me;
		if (!me) return;
		if ('opened_by' in me) {
			store.openedBy = me.opened_by ?? null;
			return;
		}
		try {
			const list = await webmailApi.sessions();
			store.openedBy = list?.find((x) => x.current)?.opened_by ?? null;
		} catch {
			// the badge is informational
		}
	}

	onMount(() => {
		void boot();
		return () => {
			stopEvents?.();
			if (folderTimer) clearTimeout(folderTimer);
		};
	});

	// Theme from the webmail settings (system / light / dark).
	// setMode reads mode-watcher's own state; untracked so this effect only follows the setting.
	$effect(() => {
		const theme = store.settings.theme;
		if (store.settingsLoaded) untrack(() => setMode(theme));
	});
</script>

{#if phase === 'loading'}
	<div class="flex h-dvh flex-col items-center justify-center gap-3 bg-background" role="status" aria-live="polite">
		<Loader2 class="h-7 w-7 animate-spin text-primary" aria-hidden="true" />
		<p class="text-sm text-muted-foreground">Opening your mailbox…</p>
	</div>
{:else if phase === 'error'}
	<div class="flex h-dvh flex-col items-center justify-center gap-3 bg-background p-6 text-center" role="alert">
		<MailWarning class="h-10 w-10 text-muted-foreground" aria-hidden="true" />
		<h1 class="text-lg font-semibold">Webmail is not available right now</h1>
		<p class="max-w-sm text-sm text-muted-foreground">{loadError}</p>
		<Button onclick={boot}><RefreshCw class="h-4 w-4" /> Try again</Button>
	</div>
{:else}
	{@render children()}

	{#if store.compose}
		{#key store.composeKey}
			<ComposeDialog init={store.compose} onclose={() => store.closeCompose()} />
		{/key}
	{/if}
	<ShortcutsDialog bind:open={store.shortcutsOpen} />
{/if}
