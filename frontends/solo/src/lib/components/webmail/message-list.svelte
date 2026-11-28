<script lang="ts" module>
	import type { MessageMenuAction } from './message-context-items.svelte';
	export type ListAction = MessageMenuAction;
</script>

<script lang="ts">
	import type { SvelteSet } from 'svelte/reactivity';
	import {
		Archive,
		ArrowDownUp,
		Check,
		FolderInput,
		Inbox,
		Loader2,
		Mail,
		MailOpen,
		OctagonAlert,
		Paperclip,
		RefreshCw,
		SearchX,
		ShieldCheck,
		Star,
		Trash2,
		X,
		Reply
	} from '@lucide/svelte';
	import { Checkbox } from '$lib/components/ui/checkbox';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Button } from '$lib/components/ui/button';
	import * as DropdownMenu from '$lib/components/ui/dropdown-menu';
	import * as ContextMenu from '$lib/components/ui/context-menu';
	import MessageContextItems from './message-context-items.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import MailAvatar from './mail-avatar.svelte';
	import IconAction from './icon-action.svelte';
	import type { MessageFilter, MessageSort, MessageSummary, WebmailFolder } from '$lib/api/webmail';
	import { DRAG_TYPE, MENU_PLACEMENT, displayName, folderLabel, folderTree, fullDate, listDate, msgKey, refOfKey, type MsgRef } from '$lib/webmail/utils';
	import { chipLabel, type SearchToken } from '$lib/webmail/search';
	import { cn } from '$lib/utils';

	let {
		folder,
		folders,
		messages,
		total,
		loading,
		loadingMore,
		error,
		selected,
		cursorKey = $bindable(null),
		openKey,
		q,
		searchTokens,
		scope,
		scopeText,
		multiFolder,
		filter,
		sort,
		onremoveterm,
		onsearchall,
		onclearsearch,
		onfilter,
		onsort,
		onopen,
		onaction,
		onloadmore,
		onrefresh
	}: {
		folder: WebmailFolder | undefined;
		folders: WebmailFolder[];
		messages: MessageSummary[];
		total: number;
		loading: boolean;
		loadingMore: boolean;
		error: string;
		/** Selected message keys (`msgKey(folder, uid)`). */
		selected: SvelteSet<string>;
		cursorKey?: string | null;
		openKey: string | null;
		/** The applied search ('' = plain folder view). */
		q: string;
		searchTokens: SearchToken[];
		/** Folder path / 'anywhere' / null (current folder) the search covers. */
		scope: string | null;
		scopeText: string;
		/** Results come from several folders: rows show which. */
		multiFolder: boolean;
		filter: MessageFilter | '';
		sort: MessageSort;
		onremoveterm: (index: number) => void;
		onsearchall: () => void;
		onclearsearch: () => void;
		onfilter: (f: MessageFilter | '') => void;
		onsort: (s: MessageSort) => void;
		onopen: (key: string) => void;
		onaction: (action: ListAction, refs: MsgRef[], target?: string) => void;
		onloadmore: () => void;
		onrefresh: () => void;
	} = $props();

	const ROW_H = 78;
	const OVERSCAN = 8;

	let scroller = $state<HTMLDivElement | null>(null);
	let scrollTop = $state(0);
	let viewH = $state(600);
	let anchorKey: string | null = null;

	const keyOf = (m: MessageSummary) => msgKey(m.folder, m.uid);
	let folderByPath = $derived(new Map(folders.map((f) => [f.path, f])));
	const isOutgoing = (m: MessageSummary) => {
		const use = folderByPath.get(m.folder)?.special_use;
		return use === 'sent' || use === 'drafts';
	};
	/** Folder shown on a row when results span folders. */
	const rowFolder = (m: MessageSummary) => {
		const f = folderByPath.get(m.folder);
		return f ? folderLabel(f) : m.folder;
	};

	let isJunk = $derived(folder?.special_use === 'junk');
	let start = $derived(Math.max(0, Math.floor(scrollTop / ROW_H) - OVERSCAN));
	let end = $derived(Math.min(messages.length, Math.ceil((scrollTop + viewH) / ROW_H) + OVERSCAN));
	let visible = $derived(messages.slice(start, end));
	let selectedCount = $derived(selected.size);
	let allSelected = $derived(messages.length > 0 && messages.every((m) => selected.has(keyOf(m))));
	let someSelected = $derived(selectedCount > 0 && !allSelected);
	let selectedList = $derived(messages.filter((m) => selected.has(keyOf(m))));
	let anyUnreadSelected = $derived(selectedList.some((m) => !m.flags.seen));
	let anyUnstarredSelected = $derived(selectedList.some((m) => !m.flags.flagged));
	let moveTargets = $derived(folderTree(folders).filter((f) => multiFolder || f.path !== folder?.path));
	let hasArchive = $derived(folders.some((f) => f.special_use === 'archive') && (multiFolder || folder?.special_use !== 'archive'));
	/** Width kept free in the sender line while the hover actions show (they replace the time). */
	let hoverBarW = $derived((hasArchive ? 4 : 3) * 28 + 4);
	/** Mouse/trackpad: rows can be dragged onto folders. Touch: a long press opens the menu instead. */
	const finePointer = typeof window !== 'undefined' && window.matchMedia?.('(pointer: fine)').matches;

	function rowEl(key: string) {
		return scroller?.querySelector<HTMLButtonElement>(`[data-key="${CSS.escape(key)}"] [data-row-main]`) ?? null;
	}

	// ── Context menu (one for the whole list; the row comes from the event) ──
	let ctxOpen = $state(false);
	let ctxKeys = $state<string[]>([]);
	let ctxRowKey: string | null = null;
	let ctxOpenedAt = 0;
	let ctxList = $derived(messages.filter((m) => ctxKeys.includes(keyOf(m))));
	let ctxRefs = $derived(ctxKeys.map(refOfKey));
	/** The menu's folder when all its messages share one (else per-folder handling in the page). */
	let ctxFolder = $derived.by(() => {
		const paths = new Set(ctxRefs.map((r) => r.folder));
		return paths.size === 1 ? folderByPath.get([...paths][0]!) : undefined;
	});

	function pickRow(e: Event) {
		const li = (e.target as Element | null)?.closest<HTMLElement>('[data-key]');
		const key = li?.dataset.key;
		if (!key) {
			ctxKeys = [];
			return;
		}
		ctxRowKey = key;
		ctxKeys = selected.has(key) && selected.size > 1 ? messages.filter((m) => selected.has(keyOf(m))).map(keyOf) : [key];
	}

	function onCtxPointerDown(e: PointerEvent) {
		// bits-ui starts its long-press timer on touch/pen; pick the row first.
		if (e.pointerType !== 'mouse') pickRow(e);
	}

	// Infinite paging: fetch the next page as the window nears the end.
	$effect(() => {
		if (!loading && !loadingMore && !error && messages.length < total && end >= messages.length - 6) onloadmore();
	});

	// Keep the keyboard cursor in view.
	$effect(() => {
		const key = cursorKey;
		if (key == null || !scroller) return;
		const i = messages.findIndex((m) => keyOf(m) === key);
		if (i < 0) return;
		const top = i * ROW_H;
		if (top < scroller.scrollTop) scroller.scrollTop = top;
		else if (top + ROW_H > scroller.scrollTop + scroller.clientHeight) scroller.scrollTop = top + ROW_H - scroller.clientHeight;
	});

	// Back to the top for a new folder / search.
	$effect(() => {
		void folder?.path;
		void q;
		void filter;
		void sort;
		if (scroller) scroller.scrollTop = 0;
	});

	function toggleAll() {
		if (allSelected) selected.clear();
		else for (const m of messages) selected.add(keyOf(m));
	}

	function toggle(key: string, value?: boolean) {
		const on = value ?? !selected.has(key);
		if (on) selected.add(key);
		else selected.delete(key);
		anchorKey = key;
	}

	function rowClick(e: MouseEvent, m: MessageSummary) {
		// The click that ends a touch long-press must not open the message under the menu.
		if (ctxOpen || Date.now() - ctxOpenedAt < 700) return;
		const key = keyOf(m);
		if (e.shiftKey && anchorKey != null) {
			e.preventDefault();
			const a = messages.findIndex((x) => keyOf(x) === anchorKey);
			const b = messages.findIndex((x) => keyOf(x) === key);
			if (a >= 0 && b >= 0) {
				for (let i = Math.min(a, b); i <= Math.max(a, b); i++) selected.add(keyOf(messages[i]!));
			}
			return;
		}
		if (e.ctrlKey || e.metaKey) {
			e.preventDefault();
			toggle(key);
			return;
		}
		cursorKey = key;
		anchorKey = key;
		onopen(key);
	}

	function rowKey(e: KeyboardEvent, index: number) {
		const go = (i: number) => {
			const m = messages[Math.max(0, Math.min(messages.length - 1, i))];
			if (!m) return;
			cursorKey = keyOf(m);
			queueMicrotask(() => rowEl(keyOf(m))?.focus());
		};
		if (e.key === 'ArrowDown') {
			e.preventDefault();
			go(index + 1);
		} else if (e.key === 'ArrowUp') {
			e.preventDefault();
			go(index - 1);
		} else if (e.key === 'Home') {
			e.preventDefault();
			go(0);
		} else if (e.key === 'End') {
			e.preventDefault();
			go(messages.length - 1);
		} else if (e.key === ' ' && !e.repeat) {
			e.preventDefault();
			const m = messages[index];
			if (m) toggle(keyOf(m));
		}
	}

	function dragStart(e: DragEvent, m: MessageSummary) {
		if (!e.dataTransfer) return;
		const key = keyOf(m);
		const items: MsgRef[] = selected.has(key) ? [...selected].map(refOfKey) : [{ folder: m.folder, uid: m.uid }];
		e.dataTransfer.effectAllowed = 'move';
		e.dataTransfer.setData(DRAG_TYPE, JSON.stringify({ items }));
		e.dataTransfer.setData('text/plain', items.length > 1 ? `${items.length} messages` : (m.subject ?? '(no subject)'));
	}

	function bulk(action: ListAction, target?: string) {
		onaction(action, [...selected].map(refOfKey), target);
	}

	const one = (m: MessageSummary): MsgRef[] => [{ folder: m.folder, uid: m.uid }];

	const FILTERS: { value: MessageFilter | ''; label: string }[] = [
		{ value: '', label: 'All' },
		{ value: 'unread', label: 'Unread' },
		{ value: 'flagged', label: 'Starred' },
		{ value: 'attachments', label: 'Attachments' }
	];

	function emptyCopy(): { title: string; description: string } {
		if (q) return { title: 'No messages found', description: `Nothing in ${scopeText} matches your search.` };
		if (filter === 'unread') return { title: 'All caught up', description: 'There are no unread messages here.' };
		if (filter === 'flagged') return { title: 'No starred messages', description: 'Star a message to find it here quickly.' };
		if (filter === 'attachments') return { title: 'No attachments', description: 'No messages here have attachments.' };
		switch (folder?.special_use) {
			case 'inbox':
				return { title: 'Your inbox is empty', description: 'New mail will show up here as soon as it arrives.' };
			case 'trash':
				return { title: 'Trash is empty', description: 'Deleted messages are kept here.' };
			case 'junk':
				return { title: 'No junk mail', description: 'Messages marked as spam end up here.' };
			case 'drafts':
				return { title: 'No drafts', description: 'Unsent messages are saved here automatically.' };
			case 'sent':
				return { title: 'Nothing sent yet', description: 'Messages you send are kept here.' };
			default:
				return { title: 'This folder is empty', description: 'Drag messages here to file them.' };
		}
	}
</script>

<div class="flex h-full min-h-0 flex-col">
	{#if q}
		<!-- Search results header: the query as removable chips -->
		<div class="border-b bg-muted/30 px-3 py-2" data-testid="wm-search-header">
			<div class="flex items-start gap-2">
				<p class="min-w-0 flex-1 text-xs text-muted-foreground" aria-live="polite">
					Search results in <span class="font-medium text-foreground">{scopeText}</span>{#if !loading}{#if error && messages.length === 0}&nbsp;—
						<span class="text-destructive" data-testid="wm-search-error">Search error</span>{:else}&nbsp;— {total}
						{total === 1 ? 'message' : 'messages'}{/if}{/if}
				</p>
				<button type="button" class="shrink-0 text-xs text-muted-foreground hover:text-foreground hover:underline" onclick={onclearsearch} data-testid="wm-search-exit">
					Clear search
				</button>
			</div>
			<ul class="mt-1.5 flex flex-wrap gap-1" aria-label="Search terms">
				{#each searchTokens as t, i (`${i}:${t.raw}`)}
					{#if t.or}
						<li class="self-center px-0.5 text-[11px] font-semibold text-muted-foreground">OR</li>
					{:else}
						<li
							class={cn(
								'flex max-w-full items-center gap-1 rounded-full border py-0.5 pl-2 pr-0.5 text-xs',
								t.negated ? 'border-destructive/30 bg-destructive/5 text-destructive' : 'bg-background'
							)}
							data-testid="wm-search-chip"
						>
							<span class="min-w-0 truncate font-mono text-[11px]" title={t.raw}>{chipLabel(t)}</span>
							<button
								type="button"
								class="flex h-4 w-4 shrink-0 items-center justify-center rounded-full hover:bg-foreground/10"
								aria-label="Remove {chipLabel(t)} from the search"
								onclick={() => onremoveterm(i)}
							>
								<X class="h-3 w-3" />
							</button>
						</li>
					{/if}
				{/each}
			</ul>
			{#if scope !== 'anywhere'}
				<button type="button" class="mt-1.5 text-xs font-medium text-primary hover:underline" onclick={onsearchall} data-testid="wm-search-all">
					Search all mail
				</button>
			{/if}
		</div>
	{/if}

	<div class="border-b px-3 py-2">
		<div class="flex items-center gap-1 overflow-x-auto" role="group" aria-label="Filter messages">
			{#each FILTERS as f (f.value)}
				<button
					type="button"
					class={cn(
						'shrink-0 rounded-full border px-2.5 py-0.5 text-xs transition-colors',
						filter === f.value ? 'border-primary bg-primary text-primary-foreground' : 'text-muted-foreground hover:bg-accent hover:text-foreground'
					)}
					aria-pressed={filter === f.value}
					onclick={() => onfilter(f.value)}
					data-testid="wm-filter-{f.value || 'all'}"
				>
					{f.label}
				</button>
			{/each}
		</div>
	</div>

	<!-- Toolbar -->
	<div class="flex h-11 shrink-0 items-center gap-1 border-b px-3">
		<Checkbox
			checked={allSelected}
			indeterminate={someSelected}
			onCheckedChange={toggleAll}
			aria-label={allSelected ? 'Deselect all' : 'Select all loaded messages'}
			disabled={messages.length === 0}
			class="mr-2"
			data-testid="wm-select-all"
		/>
		{#if selectedCount > 0}
			<span class="mr-1 text-xs font-medium tabular-nums" aria-live="polite">{selectedCount} selected</span>
			<div class="flex items-center" role="toolbar" aria-label="Selected messages">
				{#if anyUnreadSelected}
					<IconAction label="Mark as read" icon={MailOpen} onclick={() => bulk('read')} testid="wm-bulk-read" />
				{:else}
					<IconAction label="Mark as unread" icon={Mail} onclick={() => bulk('unread')} testid="wm-bulk-unread" />
				{/if}
				<IconAction
					label={anyUnstarredSelected ? 'Star' : 'Remove star'}
					icon={Star}
					onclick={() => bulk(anyUnstarredSelected ? 'star' : 'unstar')}
				/>
				{#if hasArchive}
					<IconAction label="Archive" icon={Archive} onclick={() => bulk('archive')} />
				{/if}
				<DropdownMenu.Root>
					<DropdownMenu.Trigger>
						{#snippet child({ props })}
							<Button {...props} variant="ghost" size="icon" class="h-8 w-8" aria-label="Move to folder" title="Move to folder">
								<FolderInput class="h-4 w-4" />
							</Button>
						{/snippet}
					</DropdownMenu.Trigger>
					<DropdownMenu.Content align="start" class="max-h-80 w-56 overflow-y-auto">
						<DropdownMenu.Label>Move to</DropdownMenu.Label>
						{#each moveTargets as t (t.path)}
							<DropdownMenu.Item onclick={() => bulk('move', t.path)}>
								<span style="padding-left: {t.depth * 12}px" class="truncate">{folderLabel(t)}</span>
							</DropdownMenu.Item>
						{/each}
					</DropdownMenu.Content>
				</DropdownMenu.Root>
				{#if isJunk}
					<IconAction label="Not spam" icon={ShieldCheck} onclick={() => bulk('notspam')} />
				{:else}
					<IconAction label="Report spam" icon={OctagonAlert} onclick={() => bulk('spam')} />
				{/if}
				<IconAction label="Delete" icon={Trash2} onclick={() => bulk('delete')} testid="wm-bulk-delete" />
			</div>
			<Button variant="ghost" size="sm" class="ml-auto h-7 text-xs" onclick={() => selected.clear()}>Clear</Button>
		{:else}
			<div class="min-w-0 flex-1 truncate text-xs text-muted-foreground" aria-live="polite">
				{#if loading}
					Loading…
				{:else if q}
					<span class="sr-only">{total} {total === 1 ? 'result' : 'results'}</span>
				{:else if filter}
					{total} {total === 1 ? 'result' : 'results'}
				{:else}
					{total} {total === 1 ? 'message' : 'messages'}{#if folder && folder.unread > 0 && folder.special_use !== 'sent'}, {folder.unread} unread{/if}
				{/if}
			</div>
			<DropdownMenu.Root>
				<DropdownMenu.Trigger>
					{#snippet child({ props })}
						<Button {...props} variant="ghost" size="sm" class="h-8 gap-1 text-xs text-muted-foreground" aria-label="Sort order">
							<ArrowDownUp class="h-3.5 w-3.5" />
							{sort === '-date' ? 'Newest' : 'Oldest'}
						</Button>
					{/snippet}
				</DropdownMenu.Trigger>
				<DropdownMenu.Content align="end">
					<DropdownMenu.Item onclick={() => onsort('-date')}>
						<Check class={cn('h-4 w-4', sort !== '-date' && 'invisible')} /> Newest first
					</DropdownMenu.Item>
					<DropdownMenu.Item onclick={() => onsort('date')}>
						<Check class={cn('h-4 w-4', sort !== 'date' && 'invisible')} /> Oldest first
					</DropdownMenu.Item>
				</DropdownMenu.Content>
			</DropdownMenu.Root>
			<IconAction label="Refresh" icon={RefreshCw} onclick={onrefresh} iconClass={loading ? 'animate-spin' : ''} testid="wm-refresh" />
		{/if}
	</div>

	<!-- List -->
	<div
		class="relative min-h-0 flex-1 overflow-y-auto overscroll-contain"
		bind:this={scroller}
		bind:clientHeight={viewH}
		onscroll={(e) => (scrollTop = e.currentTarget.scrollTop)}
	>
		{#if loading && messages.length === 0}
			<div aria-busy="true" aria-label="Loading messages">
				{#each Array(8) as _, i (i)}
					<div class="flex gap-3 border-b px-3 py-3" style="height: {ROW_H}px">
						<Skeleton class="h-9 w-9 rounded-full" />
						<div class="flex-1 space-y-2">
							<div class="flex justify-between"><Skeleton class="h-3.5 w-1/3" /><Skeleton class="h-3 w-10" /></div>
							<Skeleton class="h-3.5 w-2/3" />
							<Skeleton class="h-3 w-5/6" />
						</div>
					</div>
				{/each}
			</div>
		{:else if error && messages.length === 0}
			<EmptyState icon={OctagonAlert} title={q ? 'Check your search' : 'Could not load messages'} description={error}>
				{#snippet actions()}
					<Button variant="outline" size="sm" onclick={onrefresh}><RefreshCw class="h-4 w-4" /> Try again</Button>
				{/snippet}
			</EmptyState>
		{:else if messages.length === 0}
			{@const copy = emptyCopy()}
			<EmptyState icon={q ? SearchX : Inbox} title={copy.title} description={copy.description}>
				{#snippet actions()}
					{#if q}
						<div class="flex flex-col items-center gap-2 text-xs text-muted-foreground" data-testid="wm-search-empty-tips">
							<p>
								Try <code class="rounded bg-muted px-1 font-mono">from:alice has:attachment</code>,
								<code class="rounded bg-muted px-1 font-mono">subject:invoice</code> or
								<code class="rounded bg-muted px-1 font-mono">older_than:1y</code>.
							</p>
							{#if scope !== 'anywhere'}
								<Button variant="outline" size="sm" onclick={onsearchall}>Search all mail</Button>
							{/if}
						</div>
					{/if}
				{/snippet}
			</EmptyState>
		{:else}
			<ContextMenu.Root
				bind:open={ctxOpen}
				onOpenChange={(o) => {
					if (o) ctxOpenedAt = Date.now();
				}}
			>
			<ContextMenu.Trigger oncontextmenu={pickRow} onpointerdown={onCtxPointerDown}>
				{#snippet child({ props })}
			<ul
				{...props}
				class="relative outline-none"
				style="height: {messages.length * ROW_H + (loadingMore ? 48 : 0)}px"
				aria-label={q ? `Search results in ${scopeText}` : `Messages in ${folder ? folderLabel(folder) : 'folder'}`}
				data-testid="wm-message-list"
			>
				{#each visible as m, vi (keyOf(m))}
					{@const i = start + vi}
					{@const key = keyOf(m)}
					{@const outgoing = isOutgoing(m)}
					{@const who = outgoing ? (m.to[0] ?? null) : m.from}
					{@const unread = !m.flags.seen}
					{@const isOpen = key === openKey}
					{@const isSel = selected.has(key)}
					<li
						class={cn(
							'group absolute inset-x-0 flex items-stretch border-b transition-colors',
							isOpen ? 'bg-primary/10' : isSel ? 'bg-accent' : unread ? 'bg-background hover:bg-accent/60' : 'bg-muted/25 hover:bg-accent/60',
							cursorKey === key && !isOpen && 'ring-1 ring-inset ring-ring/40'
						)}
						style="top: {i * ROW_H}px; height: {ROW_H}px"
						aria-setsize={total}
						aria-posinset={i + 1}
						data-uid={m.uid}
						data-key={key}
						data-folder={m.folder}
						data-unread={unread ? 'true' : 'false'}
						data-testid="wm-message-row"
						draggable={finePointer ? 'true' : 'false'}
						ondragstart={(e) => dragStart(e, m)}
					>
						{#if unread}<span class="absolute left-0 top-0 h-full w-0.5 bg-primary" aria-hidden="true"></span>{/if}
						<div class="flex shrink-0 items-start pl-3 pt-3.5">
							<Checkbox
								checked={isSel}
								onCheckedChange={(v) => toggle(key, v === true)}
								aria-label="Select message from {displayName(who)}: {m.subject || '(no subject)'}"
								tabindex={-1}
								class="hidden group-hover:flex data-[state=checked]:flex md:flex"
							/>
						</div>
						<button
							type="button"
							data-row-main
							class="flex min-w-0 flex-1 gap-3 py-2.5 pl-2.5 pr-3 text-left outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
							tabindex={(cursorKey ?? openKey ?? (messages[0] ? keyOf(messages[0]) : null)) === key ? 0 : -1}
							aria-current={isOpen ? 'true' : undefined}
							aria-label="{unread ? 'Unread, ' : ''}{m.flags.flagged ? 'starred, ' : ''}{outgoing ? 'to' : 'from'} {displayName(who)}, {m.subject || '(no subject)'}{multiFolder ? `, in ${rowFolder(m)}` : ''}, {fullDate(m.date)}"
							onclick={(e) => rowClick(e, m)}
							onkeydown={(e) => rowKey(e, i)}
							onfocus={() => (cursorKey = key)}
						>
							<MailAvatar address={who} class="mt-0.5 hidden sm:inline-flex" />
							<div class="min-w-0 flex-1">
								<div class="flex items-baseline gap-2">
									<span class={cn('min-w-0 flex-1 truncate text-sm', unread ? 'font-semibold text-foreground' : 'text-foreground/80')}>
										{#if outgoing}<span class="text-muted-foreground">To: </span>{/if}{displayName(who)}{#if outgoing && m.to.length > 1}<span class="text-muted-foreground"> +{m.to.length - 1}</span>{/if}
									</span>
									<time
										class={cn(
											'shrink-0 text-xs tabular-nums md:group-hover:hidden md:group-has-[:focus-visible]:hidden',
											unread ? 'font-semibold text-primary' : 'text-muted-foreground'
										)}
										datetime={m.date ?? undefined}
										title={fullDate(m.date)}
									>
										{listDate(m.date)}
									</time>
									<!-- Keeps the sender clear of the hover actions, which take the time's place. -->
									<span class="hidden shrink-0 md:group-hover:block md:group-has-[:focus-visible]:block" style="width: {hoverBarW - 12}px" aria-hidden="true"></span>
								</div>
								<div class="flex items-center gap-1.5">
									{#if m.flags.answered}<Reply class="h-3 w-3 shrink-0 text-muted-foreground" aria-hidden="true" />{/if}
									<span class={cn('min-w-0 flex-1 truncate text-sm', unread ? 'font-semibold' : 'text-foreground/80')} data-testid="wm-row-subject">
										{m.subject || '(no subject)'}
									</span>
									{#if multiFolder}
										<span class="max-w-[7rem] shrink-0 truncate rounded border bg-muted/60 px-1.5 text-[10px] font-medium leading-4 text-muted-foreground" data-testid="wm-row-folder">{rowFolder(m)}</span>
									{/if}
									{#if m.has_attachments}<Paperclip class="h-3.5 w-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />{/if}
									{#if m.flags.flagged}<Star class="h-3.5 w-3.5 shrink-0 fill-amber-400 text-amber-400" aria-hidden="true" />{/if}
								</div>
								<p class="truncate text-xs text-muted-foreground">{m.preview ?? ''}</p>
							</div>
						</button>
						<!-- Hover actions (desktop) -->
						<div
							class="absolute right-2 top-1.5 hidden items-center rounded-md bg-background shadow-sm ring-1 ring-border md:group-hover:flex md:group-has-[:focus-visible]:flex"
							data-testid="wm-row-actions"
						>
							{#if hasArchive}
								<IconAction label="Archive" icon={Archive} class="h-7 w-7" onclick={() => onaction('archive', one(m))} />
							{/if}
							<IconAction label="Delete" icon={Trash2} class="h-7 w-7" onclick={() => onaction('delete', one(m))} />
							<IconAction
								label={unread ? 'Mark as read' : 'Mark as unread'}
								icon={unread ? MailOpen : Mail}
								class="h-7 w-7"
								onclick={() => onaction(unread ? 'read' : 'unread', one(m))}
							/>
							<IconAction
								label={m.flags.flagged ? 'Remove star' : 'Star'}
								icon={Star}
								class="h-7 w-7"
								pressed={m.flags.flagged}
								iconClass={m.flags.flagged ? 'fill-amber-400 text-amber-400' : ''}
								onclick={() => onaction(m.flags.flagged ? 'unstar' : 'star', one(m))}
							/>
						</div>
					</li>
				{/each}
				{#if loadingMore}
					<li class="absolute inset-x-0 flex h-12 items-center justify-center text-xs text-muted-foreground" style="top: {messages.length * ROW_H}px">
						<Loader2 class="mr-2 h-4 w-4 animate-spin" /> Loading more…
					</li>
				{/if}
			</ul>
				{/snippet}
			</ContextMenu.Trigger>
			<ContextMenu.Content
				class="w-60 max-w-[calc(100vw-1rem)]"
				{...MENU_PLACEMENT}
				data-testid="wm-row-menu"
				onCloseAutoFocus={(e) => {
					// Back to the row, not the list container.
					e.preventDefault();
					if (ctxRowKey != null) rowEl(ctxRowKey)?.focus({ preventScroll: true });
				}}
			>
				{#if ctxKeys.length}
					<MessageContextItems
						refs={ctxRefs}
						anyUnread={ctxList.some((m) => !m.flags.seen)}
						allFlagged={ctxList.length > 0 && ctxList.every((m) => m.flags.flagged)}
						folder={ctxFolder}
						{folders}
						onaction={(a, refs, t) => onaction(a, refs, t)}
					/>
				{/if}
			</ContextMenu.Content>
			</ContextMenu.Root>
			<!-- Room for the floating Compose button on phones and tablets. -->
			<div class="h-20 lg:hidden" aria-hidden="true"></div>
			{#if error}
				<div class="p-3 text-center text-xs text-destructive">
					{error} <button type="button" class="underline" onclick={onloadmore}>Retry</button>
				</div>
			{/if}
		{/if}
	</div>
</div>
