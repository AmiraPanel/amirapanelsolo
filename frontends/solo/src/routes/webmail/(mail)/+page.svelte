<script lang="ts">
	import { onMount, tick, untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { toast } from 'svelte-sonner';
	import { ArrowLeft, Search, SquarePen } from '@lucide/svelte';
	import * as Sheet from '$lib/components/ui/sheet';
	import { Button } from '$lib/components/ui/button';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import WebmailTopbar from '$lib/components/webmail/webmail-topbar.svelte';
	import FolderNav from '$lib/components/webmail/folder-nav.svelte';
	import SearchBar from '$lib/components/webmail/search-bar.svelte';
	import MessageList, { type ListAction } from '$lib/components/webmail/message-list.svelte';
	import MessageView, { type ViewAction } from '$lib/components/webmail/message-view.svelte';
	import {
		webmailApi,
		type FlagName,
		type FullMessage,
		type MessageFilter,
		type MessageSort,
		type MessageSummary,
		type SearchTerm
	} from '$lib/api/webmail';
	import { useMailStore } from '$lib/webmail/mail-store.svelte';
	import { folderLabel, groupByFolder, msgKey, refOfKey, type MsgRef } from '$lib/webmail/utils';
	import { queryScope, removeToken, scopeLabel, tokenizeQuery, tokensFromTerms, withScope } from '$lib/webmail/search';
	import { branding, type BrandingState } from '$lib/stores/branding';
	import { cn } from '$lib/utils';

	const store = useMailStore();
	let brand = $state<BrandingState | null>(null);
	$effect(() => branding.subscribe((b) => (brand = b)));

	// ── URL state: ?folder=<path>&uid=<uid>[&mf=<message folder>]
	// `folder` is the list being shown; `mf` names the open message's folder
	// when it differs (a search result from another folder). The back button
	// closes the message on phones.
	let folderPath = $derived(page.url.searchParams.get('folder') || store.inboxPath);
	let openRef = $derived.by<MsgRef | null>(() => {
		const v = Number(page.url.searchParams.get('uid'));
		if (!Number.isInteger(v) || v <= 0) return null;
		return { uid: v, folder: page.url.searchParams.get('mf') || folderPath };
	});
	let openKey = $derived(openRef ? msgKey(openRef.folder, openRef.uid) : null);
	let folder = $derived(store.folder(folderPath));
	/** The open message's folder (drives its toolbar: Drafts, Junk, Move…). */
	let messageFolder = $derived(store.folder(openRef?.folder ?? folderPath));
	let pageSize = $derived(Math.min(200, Math.max(10, store.settings.page_size || 50)));

	// ── List
	let q = $state('');
	let filter = $state<MessageFilter | ''>('');
	let sort = $state<MessageSort>('-date');
	let messages = $state<MessageSummary[]>([]);
	let total = $state(0);
	let loading = $state(true);
	let loadingMore = $state(false);
	let listError = $state('');
	/** How the server read the query (null: not a search, or an older server). */
	let searchTerms = $state<SearchTerm[] | null>(null);
	/** Selected message keys (`msgKey`). */
	const selected = new SvelteSet<string>();
	let cursorKey = $state<string | null>(null);
	let listSeq = 0;
	let listCtrl: AbortController | null = null;

	// ── Reading pane
	let message = $state<FullMessage | null>(null);
	let messageLoading = $state(false);
	let messageError = $state('');
	let showRemote = $state(false);
	let msgSeq = 0;
	let msgCtrl: AbortController | null = null;
	let markReadTimer: ReturnType<typeof setTimeout> | null = null;
	/** We pushed a history entry when opening; closing goes back instead of adding one. */
	let pushedOpen = false;

	let foldersOpen = $state(false);
	/** Phones: the search box expands over the top bar. */
	let searchOpen = $state(false);
	let searchEl = $state<HTMLInputElement | null>(null);
	let permanentDelete = $state<MsgRef[] | null>(null);
	let permanentOpen = $state(false);

	// ── Search presentation
	let searchTokens = $derived.by(() => {
		if (!q) return [];
		const local = tokenizeQuery(q);
		// Server terms carry no OR markers: use them only for plain AND queries.
		return searchTerms && searchTerms.length && !local.some((t) => t.or) ? tokensFromTerms(searchTerms) : local;
	});
	let scope = $derived(q ? queryScope(q) : null);
	let scopeText = $derived(scopeLabel(scope, folder, store.folders));
	let multiFolder = $derived(!!q && (scope === 'anywhere' || new Set(messages.map((m) => m.folder)).size > 1));

	let title = $derived(
		`${store.inboxUnread > 0 ? `(${store.inboxUnread}) ` : ''}${q ? 'Search' : folder ? folderLabel(folder) : 'Mail'} · Webmail · ${brand?.panel_name ?? 'Amira Solo'}`
	);

	const keyOf = (m: { folder: string; uid: number }) => msgKey(m.folder, m.uid);

	// ── Navigation ──────────────────────────────────────────────────────────

	function nav(params: { folder?: string; uid?: number | null; mf?: string | null }, replace = false) {
		const u = new URL(page.url);
		if (params.folder !== undefined) u.searchParams.set('folder', params.folder);
		if (params.uid !== undefined) {
			if (params.uid == null) u.searchParams.delete('uid');
			else u.searchParams.set('uid', String(params.uid));
		}
		if (params.mf !== undefined || params.uid === null) {
			if (params.mf) u.searchParams.set('mf', params.mf);
			else u.searchParams.delete('mf');
		}
		return goto(`${u.pathname}${u.search}`, { replaceState: replace, keepFocus: true, noScroll: true });
	}

	function selectFolder(path: string) {
		foldersOpen = false;
		if (path === folderPath && openRef == null && !q) {
			void loadList();
			return;
		}
		q = '';
		filter = '';
		selected.clear();
		cursorKey = null;
		pushedOpen = false;
		void nav({ folder: path, uid: null });
	}

	function isDraftsFolder(path: string) {
		return store.folder(path)?.special_use === 'drafts';
	}

	function openMessage(key: string) {
		cursorKey = key;
		const ref = refOfKey(key);
		if (isDraftsFolder(ref.folder)) {
			void openDraft(ref);
			return;
		}
		if (key === openKey) return;
		const replace = openRef != null;
		if (!replace) pushedOpen = true;
		void nav({ folder: folderPath, uid: ref.uid, mf: ref.folder === folderPath ? null : ref.folder }, replace);
	}

	function closeMessage() {
		if (openRef == null) return;
		if (pushedOpen) {
			pushedOpen = false;
			history.back();
		} else {
			void nav({ uid: null }, true);
		}
	}

	/** Reply / forward from a context menu: the row may not be the open message. */
	async function composeFor(ref: MsgRef, mode: 'reply' | 'reply_all' | 'forward') {
		try {
			const m =
				message && message.uid === ref.uid && message.folder === ref.folder
					? ($state.snapshot(message) as FullMessage)
					: await webmailApi.getMessage(ref.folder, ref.uid, { peek: true });
			store.openCompose({ mode, original: m });
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not open the message');
		}
	}

	async function openDraft(ref: MsgRef) {
		try {
			const m = await webmailApi.getMessage(ref.folder, ref.uid, { peek: true });
			store.openCompose({ mode: 'draft', original: m });
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not open the draft');
		}
	}

	// ── Search ──────────────────────────────────────────────────────────────

	function runSearch(v: string) {
		const next = v.trim();
		selected.clear();
		cursorKey = null;
		if (next === q) {
			void loadList();
			return;
		}
		q = next;
	}

	function openMobileSearch() {
		searchOpen = true;
		void tick().then(() => searchEl?.focus());
	}

	// ── Loading ─────────────────────────────────────────────────────────────

	/** Every summary knows its folder (older servers omit it for one-folder lists). */
	function withFolder(list: MessageSummary[] | null | undefined, fallback: string): MessageSummary[] {
		return (list ?? []).map((m) => (m.folder ? m : { ...m, folder: fallback }));
	}

	function pruneSelection() {
		const present = new Set(messages.map(keyOf));
		for (const k of [...selected]) if (!present.has(k)) selected.delete(k);
	}

	async function loadList() {
		const seq = ++listSeq;
		listCtrl?.abort();
		listCtrl = new AbortController();
		const path = folderPath;
		loading = true;
		listError = '';
		messages = [];
		total = 0;
		searchTerms = null;
		try {
			const r = await webmailApi.listMessages(
				{ folder: path, page: 1, per_page: pageSize, q: q || undefined, filter: filter || undefined, sort },
				listCtrl.signal
			);
			if (seq !== listSeq) return;
			messages = withFolder(r.messages, path);
			total = r.total ?? messages.length;
			searchTerms = r.query?.terms ?? null;
			pruneSelection();
		} catch (err) {
			if (err instanceof DOMException && err.name === 'AbortError') return;
			if (seq === listSeq) listError = err instanceof Error ? err.message : 'Could not load messages';
		} finally {
			if (seq === listSeq) loading = false;
		}
	}

	async function loadMore() {
		if (loadingMore || loading || messages.length >= total) return;
		const seq = listSeq;
		const path = folderPath;
		loadingMore = true;
		listError = '';
		try {
			const r = await webmailApi.listMessages({
				folder: path,
				page: Math.floor(messages.length / pageSize) + 1,
				per_page: pageSize,
				q: q || undefined,
				filter: filter || undefined,
				sort
			});
			if (seq !== listSeq) return;
			const have = new Set(messages.map(keyOf));
			const fresh = withFolder(r.messages, path).filter((m) => !have.has(keyOf(m)));
			messages = [...messages, ...fresh];
			// An empty page means the server has nothing more, whatever total said.
			total = fresh.length === 0 ? messages.length : r.total;
		} catch (err) {
			if (seq === listSeq) listError = err instanceof Error ? err.message : 'Could not load more messages';
		} finally {
			loadingMore = false;
		}
	}

	/** Re-read the top of the list without a loading state (live updates). */
	async function silentRefresh() {
		if (loading) return;
		const seq = listSeq;
		const path = folderPath;
		const per = Math.min(200, Math.max(pageSize, messages.length));
		try {
			const r = await webmailApi.listMessages({
				folder: path,
				page: 1,
				per_page: per,
				q: q || undefined,
				filter: filter || undefined,
				sort
			});
			if (seq !== listSeq) return;
			const top = withFolder(r.messages, path);
			if (messages.length <= per) {
				messages = top;
			} else {
				const keys = new Set(top.map(keyOf));
				messages = [...top, ...messages.slice(per).filter((m) => !keys.has(keyOf(m)))];
			}
			total = r.total;
			pruneSelection();
		} catch {
			// next event will try again
		}
	}

	async function loadMessage(ref: MsgRef, remote = false) {
		const seq = ++msgSeq;
		msgCtrl?.abort();
		msgCtrl = new AbortController();
		if (markReadTimer) clearTimeout(markReadTimer);
		messageLoading = true;
		messageError = '';
		if (!remote) {
			message = null;
			showRemote = false;
		}
		const delay = Math.max(0, store.settings.mark_read_delay_s || 0);
		const peek = delay > 0;
		try {
			const m = await webmailApi.getMessage(ref.folder, ref.uid, { peek, allowRemote: remote }, msgCtrl.signal);
			if (seq !== msgSeq) return;
			const summary = messages.find((x) => x.uid === ref.uid && x.folder === ref.folder);
			const wasUnread = summary ? !summary.flags.seen : !m.flags.seen;
			message = { ...m, folder: m.folder || ref.folder };
			showRemote = remote;
			if (peek) {
				if (wasUnread) markReadTimer = setTimeout(() => void setFlags([ref], ['seen'], []), delay * 1000);
			} else if (wasUnread) {
				// The server marked it read when we fetched it.
				applyFlagLocally([ref], 'seen', true);
				if (message) message.flags.seen = true;
			}
		} catch (err) {
			if (err instanceof DOMException && err.name === 'AbortError') return;
			if (seq === msgSeq) messageError = err instanceof Error ? err.message : 'Could not open the message';
		} finally {
			if (seq === msgSeq) messageLoading = false;
		}
	}

	// Folder / query → list.
	$effect(() => {
		void folderPath;
		void q;
		void filter;
		void sort;
		void pageSize;
		untrack(() => void loadList());
	});

	// URL message → reading pane.
	$effect(() => {
		const ref = openRef;
		untrack(() => {
			if (ref == null) {
				msgSeq++;
				msgCtrl?.abort();
				if (markReadTimer) clearTimeout(markReadTimer);
				message = null;
				messageError = '';
				messageLoading = false;
				pushedOpen = false;
			} else if (!message || message.uid !== ref.uid || message.folder !== ref.folder) {
				void loadMessage(ref);
			}
		});
	});

	// Live updates / changes made elsewhere (compose, other views).
	$effect(() => {
		const c = store.change;
		untrack(() => {
			if (c.tick === 0) return;
			if (c.folder === null || c.folder === folderPath || messages.some((m) => m.folder === c.folder)) void silentRefresh();
		});
	});

	// ── Actions ─────────────────────────────────────────────────────────────

	function applyFlagLocally(refs: MsgRef[], flag: FlagName, on: boolean): number {
		const keys = new Set(refs.map(keyOf));
		const unreadDelta = new Map<string, number>();
		let changed = 0;
		for (const m of messages) {
			if (!keys.has(keyOf(m))) continue;
			if (m.flags[flag] !== on) {
				m.flags[flag] = on;
				changed++;
				if (flag === 'seen') unreadDelta.set(m.folder, (unreadDelta.get(m.folder) ?? 0) + (on ? -1 : 1));
			}
		}
		for (const [f, d] of unreadDelta) store.adjustUnread(f, d);
		if (message && keys.has(keyOf(message))) message.flags[flag] = on;
		return changed;
	}

	async function setFlags(refs: MsgRef[], add: FlagName[], remove: FlagName[]) {
		if (refs.length === 0) return;
		const keys = new Set(refs.map(keyOf));
		const before = messages.filter((m) => keys.has(keyOf(m))).map((m) => ({ key: keyOf(m), flags: { ...m.flags } }));
		const prevMsgFlags = message ? { ...message.flags } : null;
		for (const f of add) applyFlagLocally(refs, f, true);
		for (const f of remove) applyFlagLocally(refs, f, false);
		try {
			for (const [f, uids] of groupByFolder(refs)) await webmailApi.setFlags(f, uids, add, remove);
		} catch (err) {
			// Roll back.
			for (const b of before) {
				const m = messages.find((x) => keyOf(x) === b.key);
				if (!m) continue;
				if (m.flags.seen !== b.flags.seen) store.adjustUnread(m.folder, b.flags.seen ? -1 : 1);
				m.flags = b.flags;
			}
			if (message && prevMsgFlags) message.flags = prevMsgFlags;
			toast.error(err instanceof Error ? err.message : 'Could not update the messages');
		}
	}

	/** Remove rows locally after a move/delete; returns the key to put the cursor on. */
	function removeLocally(refs: MsgRef[]): string | null {
		const keys = new Set(refs.map(keyOf));
		const firstIdx = messages.findIndex((m) => keys.has(keyOf(m)));
		const unreadGone = new Map<string, number>();
		for (const m of messages) if (keys.has(keyOf(m)) && !m.flags.seen) unreadGone.set(m.folder, (unreadGone.get(m.folder) ?? 0) + 1);
		const before = messages.length;
		messages = messages.filter((m) => !keys.has(keyOf(m)));
		total = Math.max(0, total - (before - messages.length));
		for (const k of keys) selected.delete(k);
		for (const [f, n] of unreadGone) store.adjustUnread(f, -n);
		const next = messages[Math.min(Math.max(0, firstIdx), messages.length - 1)];
		return next ? keyOf(next) : null;
	}

	function folderUse(path: string) {
		return store.folder(path)?.special_use ?? null;
	}

	async function act(action: ListAction | ViewAction, refs: MsgRef[], target?: string) {
		if (refs.length === 0) return;
		const n = refs.length;
		const what = n === 1 ? 'Message' : `${n} messages`;
		try {
			switch (action) {
				case 'reply':
				case 'reply_all':
				case 'forward':
					if (n === 1) await composeFor(refs[0]!, action);
					return;
				case 'edit_draft':
					if (n === 1) await openDraft(refs[0]!);
					return;
				case 'read':
					return await setFlags(refs, ['seen'], []);
				case 'unread':
					await setFlags(refs, [], ['seen']);
					if (message && refs.some((r) => r.uid === message!.uid && r.folder === message!.folder)) closeMessage();
					return;
				case 'star':
					return await setFlags(refs, ['flagged'], []);
				case 'unstar':
					return await setFlags(refs, [], ['flagged']);
				case 'archive': {
					const archive = store.special('archive');
					if (!archive) {
						toast.info('There is no Archive folder. Create one or use Move to.');
						return;
					}
					const todo = refs.filter((r) => r.folder !== archive.path);
					for (const [f, uids] of groupByFolder(todo)) await webmailApi.move(f, uids, archive.path);
					afterRemoval(todo, archive.path, `${what} archived`);
					return;
				}
				case 'move': {
					if (!target) return;
					const todo = refs.filter((r) => r.folder !== target);
					if (todo.length === 0) return;
					for (const [f, uids] of groupByFolder(todo)) await webmailApi.move(f, uids, target);
					const t = store.folder(target);
					afterRemoval(todo, target, `${todo.length === 1 ? 'Message' : `${todo.length} messages`} moved to ${t ? folderLabel(t) : target}`);
					return;
				}
				case 'delete': {
					const isPermanent = (r: MsgRef) => ['trash', 'junk'].includes(folderUse(r.folder) ?? '');
					const toTrash = refs.filter((r) => !isPermanent(r));
					const forGood = refs.filter(isPermanent);
					if (toTrash.length) {
						for (const [f, uids] of groupByFolder(toTrash)) await webmailApi.delete(f, uids);
						afterRemoval(toTrash, store.special('trash')?.path ?? null, `${toTrash.length === 1 ? 'Message' : `${toTrash.length} messages`} moved to Trash`);
					}
					if (forGood.length) {
						permanentDelete = forGood;
						permanentOpen = true;
					}
					return;
				}
				case 'spam': {
					const todo = refs.filter((r) => folderUse(r.folder) !== 'junk');
					for (const [f, uids] of groupByFolder(todo)) await webmailApi.spam(f, uids, true);
					afterRemoval(todo, store.special('junk')?.path ?? null, n === 1 ? 'Reported as spam' : `${n} messages reported as spam`);
					return;
				}
				case 'notspam': {
					for (const [f, uids] of groupByFolder(refs)) await webmailApi.spam(f, uids, false);
					const fromJunk = refs.filter((r) => folderUse(r.folder) === 'junk');
					if (fromJunk.length) afterRemoval(fromJunk, store.inboxPath, `${what} moved to Inbox`);
					else {
						toast.success('Marked as not spam');
						if (message) message.spam = { ...(message.spam ?? {}), is_spam: false };
					}
					return;
				}
			}
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'The action failed');
		}
	}

	function afterRemoval(refs: MsgRef[], movedTo: string | null, msg: string) {
		if (refs.length === 0) return;
		const keys = new Set(refs.map(keyOf));
		const movedUnread = messages.filter((m) => keys.has(keyOf(m)) && !m.flags.seen).length;
		const next = removeLocally(refs);
		if (movedTo && movedUnread) store.adjustUnread(movedTo, movedUnread);
		if (movedTo) store.notifyChanged(movedTo);
		if (openKey != null && keys.has(openKey)) {
			cursorKey = next;
			closeMessage();
		} else if (cursorKey != null && keys.has(cursorKey)) {
			cursorKey = next;
		}
		toast.success(msg);
		void store.loadFolders();
	}

	/** Trash / Junk was emptied: nothing of it can stay on screen. */
	function folderEmptied(path: string) {
		if (path !== folderPath && !messages.some((m) => m.folder === path)) return;
		selected.clear();
		cursorKey = null;
		if (openRef != null && (openRef.folder === path || path === folderPath)) closeMessage();
		void loadList();
	}

	async function confirmPermanentDelete() {
		const refs = permanentDelete ?? [];
		try {
			for (const [f, uids] of groupByFolder(refs)) await webmailApi.delete(f, uids);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not delete');
			throw err;
		}
		afterRemoval(refs, null, refs.length === 1 ? 'Message deleted permanently' : `${refs.length} messages deleted permanently`);
		permanentDelete = null;
	}

	function viewAction(action: ViewAction, target?: string) {
		if (!message) return;
		switch (action) {
			case 'reply':
			case 'reply_all':
			case 'forward':
				store.openCompose({ mode: action, original: $state.snapshot(message) as FullMessage });
				return;
			case 'edit_draft':
				store.openCompose({ mode: 'draft', original: $state.snapshot(message) as FullMessage });
				return;
			default:
				void act(action, [{ folder: message.folder, uid: message.uid }], target);
		}
	}

	// ── Keyboard shortcuts (design: c r a f e # j k s / u) ──────────────────

	function isTyping(t: EventTarget | null): boolean {
		const el = t as HTMLElement | null;
		if (!el) return false;
		return el.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName);
	}

	function step(delta: 1 | -1) {
		if (messages.length === 0) return;
		const ref = openKey ?? cursorKey;
		const i = ref == null ? -1 : messages.findIndex((m) => keyOf(m) === ref);
		const nextIdx = i < 0 ? 0 : Math.max(0, Math.min(messages.length - 1, i + delta));
		const m = messages[nextIdx];
		if (!m) return;
		if (isDraftsFolder(m.folder)) cursorKey = keyOf(m);
		else openMessage(keyOf(m));
	}

	function targetRefs(): MsgRef[] {
		if (openRef != null) return [openRef];
		if (selected.size) return [...selected].map(refOfKey);
		return cursorKey != null ? [refOfKey(cursorKey)] : [];
	}

	function onKeydown(e: KeyboardEvent) {
		if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) return;
		if (isTyping(e.target)) return;
		if (store.compose || document.querySelector('[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"], [role="menu"][data-state="open"]')) return;
		const k = e.key;
		const handled = () => e.preventDefault();
		switch (k) {
			case 'c':
				handled();
				store.openCompose({ mode: 'new' });
				break;
			case '/':
				handled();
				if (window.matchMedia('(max-width: 767px)').matches) openMobileSearch();
				else {
					searchEl?.focus();
					searchEl?.select();
				}
				break;
			case 'j':
				handled();
				step(1);
				break;
			case 'k':
				handled();
				step(-1);
				break;
			case 'u':
				if (openRef != null) {
					handled();
					closeMessage();
				}
				break;
			case 'U': {
				const refs = targetRefs();
				if (refs.length) {
					handled();
					void act('unread', refs);
				}
				break;
			}
			case 'r':
			case 'a':
			case 'f':
				if (message) {
					handled();
					viewAction(k === 'r' ? 'reply' : k === 'a' ? 'reply_all' : 'forward');
				}
				break;
			case 'e': {
				const refs = targetRefs();
				if (refs.length) {
					handled();
					void act('archive', refs);
				}
				break;
			}
			case '#':
			case 'Delete': {
				const refs = targetRefs();
				if (refs.length) {
					handled();
					void act('delete', refs);
				}
				break;
			}
			case 's': {
				const key = openKey ?? cursorKey;
				const m = key != null ? messages.find((x) => keyOf(x) === key) : undefined;
				const flagged = m?.flags.flagged ?? message?.flags.flagged ?? false;
				if (key != null) {
					handled();
					void act(flagged ? 'unstar' : 'star', [refOfKey(key)]);
				}
				break;
			}
			case 'x':
				if (cursorKey != null) {
					handled();
					if (selected.has(cursorKey)) selected.delete(cursorKey);
					else selected.add(cursorKey);
				}
				break;
			case 'Enter':
				if (cursorKey != null && (e.target === document.body || e.target === null)) {
					handled();
					openMessage(cursorKey);
				}
				break;
			case '?':
				handled();
				store.shortcutsOpen = true;
				break;
			case 'Escape':
				if (selected.size) {
					handled();
					selected.clear();
				}
				break;
		}
	}

	onMount(() => {
		return () => {
			listCtrl?.abort();
			msgCtrl?.abort();
			if (markReadTimer) clearTimeout(markReadTimer);
		};
	});
</script>

<svelte:head>
	<title>{title}</title>
</svelte:head>

<svelte:window onkeydown={onKeydown} />

<div class="flex h-dvh flex-col overflow-hidden bg-background" data-testid="wm-app">
	<WebmailTopbar onmenu={() => (foldersOpen = true)}>
		<div class="flex min-w-0 items-center gap-1">
			<span class="ml-1 block min-w-0 flex-1 truncate text-sm font-medium text-muted-foreground md:hidden" aria-live="polite">
				{#if q}Search{:else}{folder ? folderLabel(folder) : ''}{#if folder && folder.unread > 0 && folder.special_use !== 'sent'}&nbsp;({folder.unread}){/if}{/if}
			</span>
			<!-- One search box: inline from md up; on phones it expands over the top bar. -->
			<div
				class={cn(
					'min-w-0 flex-1 md:mx-auto md:flex md:max-w-2xl md:items-center',
					searchOpen
						? 'fixed inset-x-0 top-0 z-40 flex h-14 items-center gap-1 border-b bg-background px-2 md:static md:h-auto md:border-0 md:bg-transparent md:px-0'
						: 'hidden'
				)}
			>
				{#if searchOpen}
					<Button variant="ghost" size="icon" class="h-9 w-9 shrink-0 md:hidden" aria-label="Close search" onclick={() => (searchOpen = false)}>
						<ArrowLeft class="h-5 w-5" />
					</Button>
				{/if}
				<SearchBar
					value={q}
					{folder}
					folders={store.folders}
					bind:inputEl={searchEl}
					onsearch={(v) => {
						runSearch(v);
						if (v) searchOpen = false;
					}}
				/>
			</div>
			<Button variant="ghost" size="icon" class="h-9 w-9 shrink-0 md:hidden" aria-label="Search mail" onclick={openMobileSearch} data-testid="wm-search-open">
				<Search class="h-5 w-5" />
			</Button>
		</div>
	</WebmailTopbar>

	<div class="flex min-h-0 flex-1">
		<aside class="hidden w-60 shrink-0 border-r bg-muted/20 lg:block" aria-label="Mailboxes">
			<FolderNav
				current={folderPath}
				onselect={selectFolder}
				onemptied={folderEmptied}
				ondropmessages={(to, items) => void act('move', items, to)}
				onfolderchanged={(oldPath, newPath) => {
					if (oldPath === folderPath) selectFolder(newPath ?? store.inboxPath);
				}}
			/>
		</aside>

		<section
			class={cn('min-h-0 w-full shrink-0 border-r md:w-[340px] xl:w-[400px]', openRef != null ? 'hidden md:block' : 'block')}
			aria-label={q ? 'Search results' : 'Message list'}
		>
			<MessageList
				{folder}
				folders={store.folders}
				{messages}
				{total}
				{loading}
				{loadingMore}
				error={listError}
				{selected}
				bind:cursorKey
				{openKey}
				{q}
				{searchTokens}
				{scope}
				{scopeText}
				{multiFolder}
				{filter}
				{sort}
				onremoveterm={(i) => runSearch(removeToken(searchTokens, i))}
				onsearchall={() => runSearch(withScope(q, 'anywhere'))}
				onclearsearch={() => runSearch('')}
				onfilter={(f) => {
					filter = f;
					selected.clear();
				}}
				onsort={(s) => (sort = s)}
				onopen={openMessage}
				onaction={(a, refs, t) => void act(a, refs, t)}
				onloadmore={() => void loadMore()}
				onrefresh={() => {
					void loadList();
					void store.loadFolders();
				}}
			/>
		</section>

		<section class={cn('min-h-0 min-w-0 flex-1', openRef != null ? 'block' : 'hidden md:block')} aria-label="Reading pane">
			<MessageView
				{message}
				loading={messageLoading}
				error={messageError}
				folder={messageFolder}
				{showRemote}
				onback={closeMessage}
				onaction={viewAction}
				onshowimages={() => {
					if (openRef != null) void loadMessage(openRef, true);
				}}
				onretry={() => {
					if (openRef != null) void loadMessage(openRef);
				}}
			/>
		</section>
	</div>
</div>

{#if !store.compose}
	<!-- Phones and tablets: the sidebar (and its Compose button) is in a drawer. -->
	<Button
		size="icon"
		class="fixed bottom-[max(1rem,calc(env(safe-area-inset-bottom)+0.75rem))] right-[max(1rem,calc(env(safe-area-inset-right)+0.75rem))] z-30 h-14 w-14 rounded-2xl shadow-lg lg:hidden"
		onclick={() => store.openCompose({ mode: 'new' })}
		aria-label="Compose"
		aria-keyshortcuts="c"
		data-testid="wm-compose-fab"
	>
		<SquarePen class="h-6 w-6" />
	</Button>
{/if}

<Sheet.Root bind:open={foldersOpen}>
	<Sheet.Content side="left" class="w-72 gap-0 p-0 sm:max-w-xs">
		<Sheet.Header class="border-b px-4 py-3">
			<Sheet.Title class="text-base">Folders</Sheet.Title>
			<Sheet.Description class="sr-only">Choose a mailbox folder</Sheet.Description>
		</Sheet.Header>
		<div class="min-h-0 flex-1">
			<FolderNav
				current={folderPath}
				onselect={selectFolder}
				onemptied={folderEmptied}
				ondropmessages={(to, items) => void act('move', items, to)}
				onfolderchanged={(oldPath, newPath) => {
					if (oldPath === folderPath) selectFolder(newPath ?? store.inboxPath);
				}}
			/>
		</div>
	</Sheet.Content>
</Sheet.Root>

<ConfirmDialog
	bind:open={permanentOpen}
	title="Delete permanently?"
	description={permanentDelete && permanentDelete.length > 1
		? `${permanentDelete.length} messages will be deleted for good. This cannot be undone.`
		: 'This message will be deleted for good. This cannot be undone.'}
	confirmLabel="Delete permanently"
	onConfirm={confirmPermanentDelete}
/>
