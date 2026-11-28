<script lang="ts">
	import { MediaQuery } from 'svelte/reactivity';
	import { Clock, Folder, Search, SlidersHorizontal, User, X, Hash } from '@lucide/svelte';
	import * as Popover from '$lib/components/ui/popover';
	import * as Sheet from '$lib/components/ui/sheet';
	import SearchAdvanced from './search-advanced.svelte';
	import { webmailApi, type WebmailFolder } from '$lib/api/webmail';
	import { folderLabel, folderTree } from '$lib/webmail/utils';
	import { OPERATOR_VALUES, SEARCH_OPERATORS } from '$lib/webmail/search';
	import { useMailStore } from '$lib/webmail/mail-store.svelte';
	import { cn } from '$lib/utils';

	/**
	 * The search box: operator syntax (the server parses it), Enter searches,
	 * Escape clears, autocomplete for operators / contacts / folders / values,
	 * recent searches, and the advanced-search panel (popover; a sheet on phones).
	 */
	let {
		value,
		folder,
		folders,
		inputEl = $bindable(null),
		onsearch
	}: {
		/** The query currently applied. */
		value: string;
		folder: WebmailFolder | undefined;
		folders: WebmailFolder[];
		inputEl?: HTMLInputElement | null;
		onsearch: (q: string) => void;
	} = $props();

	const store = useMailStore();
	const phone = new MediaQuery('max-width: 767px');

	let text = $state('');
	let focused = $state(false);
	let dismissed = $state(false);
	let caret = $state(0);
	let active = $state(-1);
	let advancedOpen = $state(false);

	// Follow the applied query (chip removed, folder changed, advanced search).
	$effect(() => {
		text = value;
	});

	// ── Recent searches (per mailbox, this browser only) ────────────────────
	const recentKey = $derived(`amira-wm-recent-searches:${store.email}`);
	let recent = $state<string[]>([]);

	$effect(() => {
		try {
			const raw = localStorage.getItem(recentKey);
			const list = raw ? JSON.parse(raw) : [];
			recent = Array.isArray(list) ? list.filter((x): x is string => typeof x === 'string').slice(0, 10) : [];
		} catch {
			recent = [];
		}
	});

	function remember(q: string) {
		recent = [q, ...recent.filter((x) => x !== q)].slice(0, 10);
		try {
			localStorage.setItem(recentKey, JSON.stringify(recent));
		} catch {
			// private mode / storage blocked: recent searches just aren't kept
		}
	}

	function forgetRecent() {
		recent = [];
		try {
			localStorage.removeItem(recentKey);
		} catch {
			// ignore
		}
	}

	// ── Autocomplete ────────────────────────────────────────────────────────
	interface Suggestion {
		id: string;
		kind: 'recent' | 'operator' | 'contact' | 'folder' | 'value';
		label: string;
		detail?: string;
		/** Replaces the token under the caret (or the whole box for recent). */
		insert: string;
	}

	let contactHits = $state<{ name: string | null; email: string }[]>([]);
	let contactTimer: ReturnType<typeof setTimeout> | null = null;
	let contactCtrl: AbortController | null = null;

	/** The word being typed: from the last space before the caret to the caret. */
	let token = $derived.by(() => {
		const before = text.slice(0, caret);
		const start = before.search(/\S*$/);
		return { start, text: before.slice(start) };
	});
	let tokenParts = $derived.by(() => {
		const m = /^(-?)([a-z_]+):(.*)$/i.exec(token.text);
		return m ? { neg: m[1]!, op: m[2]!.toLowerCase(), val: m[3]!.replace(/^"/, '') } : null;
	});

	// Contacts for from: / to: / cc: / bcc:
	$effect(() => {
		const tp = tokenParts;
		const want = tp && ['from', 'to', 'cc', 'bcc'].includes(tp.op) && focused ? tp.val : null;
		if (contactTimer) clearTimeout(contactTimer);
		if (want === null) {
			contactHits = [];
			return;
		}
		contactTimer = setTimeout(async () => {
			contactCtrl?.abort();
			contactCtrl = new AbortController();
			try {
				const list = await webmailApi.contacts(want || undefined, contactCtrl.signal);
				contactHits = (list ?? []).slice(0, 8).map((c) => ({ name: c.name, email: c.email }));
			} catch {
				// suggestions are optional
			}
		}, 180);
	});

	function quoted(v: string) {
		return /\s/.test(v) ? `"${v}"` : v;
	}

	let suggestions = $derived.by<Suggestion[]>(() => {
		if (!focused || dismissed) return [];
		if (!text.trim()) {
			return recent.map((r, i) => ({ id: `r${i}`, kind: 'recent', label: r, insert: r }));
		}
		const tp = tokenParts;
		if (tp) {
			const v = tp.val.toLowerCase();
			if (['from', 'to', 'cc', 'bcc'].includes(tp.op)) {
				return contactHits.map((c) => ({
					id: `c${c.email}`,
					kind: 'contact',
					label: c.email,
					detail: c.name ?? undefined,
					insert: `${tp.neg}${tp.op}:${c.email}`
				}));
			}
			if (tp.op === 'in') {
				const opts: Suggestion[] = [
					{ id: 'f*', kind: 'folder', label: 'anywhere', detail: 'All mail except Trash and Junk', insert: `${tp.neg}in:anywhere` },
					...folderTree(folders).map((f) => ({
						id: `f${f.path}`,
						kind: 'folder' as const,
						label: f.path,
						detail: folderLabel(f) !== f.path ? folderLabel(f) : undefined,
						insert: `${tp.neg}in:${quoted(f.path)}`
					}))
				];
				return opts.filter((o) => !v || o.label.toLowerCase().includes(v) || (o.detail ?? '').toLowerCase().includes(v)).slice(0, 10);
			}
			const values = OPERATOR_VALUES[tp.op];
			if (values) {
				return values
					.filter((x) => x.startsWith(v) && x !== v)
					.map((x) => ({ id: `v${x}`, kind: 'value', label: `${tp.op}:${x}`, insert: `${tp.neg}${tp.op}:${x}` }));
			}
			return [];
		}
		const word = /^(-?)([a-z_]+)$/i.exec(token.text);
		if (word && word[2]!.length >= 1) {
			const w = word[2]!.toLowerCase();
			return SEARCH_OPERATORS.filter((op) => op.startsWith(w) && op !== w)
				.slice(0, 6)
				.map((op) => ({ id: `o${op}`, kind: 'operator', label: `${op}:`, insert: `${word[1]}${op}:` }));
		}
		return [];
	});

	let listOpen = $derived(suggestions.length > 0);

	$effect(() => {
		void suggestions;
		active = -1;
	});

	function syncCaret() {
		caret = inputEl?.selectionStart ?? text.length;
	}

	function apply(s: Suggestion) {
		if (s.kind === 'recent') {
			text = s.insert;
			submit();
			return;
		}
		const before = text.slice(0, token.start);
		const after = text.slice(caret).replace(/^\S*/, '');
		const glue = s.insert.endsWith(':') ? '' : ' ';
		text = `${before}${s.insert}${glue}${after.replace(/^\s+/, '')}`;
		const pos = before.length + s.insert.length + glue.length;
		queueMicrotask(() => {
			inputEl?.focus();
			inputEl?.setSelectionRange(pos, pos);
			caret = pos;
		});
	}

	function submit() {
		const q = text.trim();
		dismissed = true;
		if (q) remember(q);
		onsearch(q);
	}

	function onKey(e: KeyboardEvent) {
		if (e.key === 'ArrowDown' && listOpen) {
			e.preventDefault();
			active = (active + 1) % suggestions.length;
		} else if (e.key === 'ArrowUp' && listOpen) {
			e.preventDefault();
			active = active <= 0 ? suggestions.length - 1 : active - 1;
		} else if (e.key === 'Enter') {
			e.preventDefault();
			if (listOpen && active >= 0) apply(suggestions[active]!);
			else submit();
		} else if (e.key === 'Tab' && listOpen && (active >= 0 || suggestions.length === 1) && !e.shiftKey) {
			e.preventDefault();
			apply(suggestions[Math.max(0, active)]!);
		} else if (e.key === 'Escape') {
			e.preventDefault();
			if (listOpen) dismissed = true;
			else if (text || value) {
				text = '';
				dismissed = false;
				onsearch('');
			} else inputEl?.blur();
		}
	}

	function runAdvanced(q: string) {
		advancedOpen = false;
		text = q;
		submit();
	}

	const ICON = { recent: Clock, contact: User, folder: Folder, value: Hash, operator: Hash };
</script>

<div class="relative w-full min-w-0" data-testid="wm-search-bar">
	<div
		class={cn(
			'flex h-10 w-full items-center rounded-full border bg-muted/50 pl-3 pr-1 transition-colors focus-within:border-ring focus-within:bg-background focus-within:ring-[3px] focus-within:ring-ring/40',
			listOpen && 'rounded-b-none rounded-t-[1.25rem]'
		)}
	>
		<Search class="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
		<input
			bind:this={inputEl}
			bind:value={text}
			type="search"
			role="combobox"
			aria-expanded={listOpen}
			aria-controls="wm-search-suggestions"
			aria-autocomplete="list"
			aria-activedescendant={active >= 0 ? `wm-sugg-${active}` : undefined}
			aria-label="Search mail"
			aria-keyshortcuts="/"
			autocomplete="off"
			spellcheck="false"
			placeholder="Search {folder ? folderLabel(folder) : 'mail'} — try from:alice has:attachment"
			class="h-full min-w-0 flex-1 bg-transparent px-2 text-sm outline-none placeholder:text-muted-foreground [&::-webkit-search-cancel-button]:hidden"
			oninput={() => {
				dismissed = false;
				syncCaret();
			}}
			onkeydown={onKey}
			onkeyup={syncCaret}
			onclick={() => {
				dismissed = false;
				syncCaret();
			}}
			onfocus={() => {
				focused = true;
				dismissed = false;
				syncCaret();
			}}
			onblur={() => (focused = false)}
			data-testid="wm-search"
		/>
		{#if text}
			<button
				type="button"
				class="flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-muted-foreground hover:bg-accent hover:text-foreground"
				aria-label="Clear search"
				onclick={() => {
					text = '';
					if (value) onsearch('');
					inputEl?.focus();
				}}
				data-testid="wm-search-clear"
			>
				<X class="h-4 w-4" />
			</button>
		{/if}
		{#if phone.current}
			<button
				type="button"
				class="flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-muted-foreground hover:bg-accent hover:text-foreground"
				aria-label="Advanced search"
				aria-haspopup="dialog"
				onclick={() => (advancedOpen = true)}
				data-testid="wm-search-advanced"
			>
				<SlidersHorizontal class="h-4 w-4" />
			</button>
		{:else}
			<Popover.Root bind:open={advancedOpen}>
				<Popover.Trigger>
					{#snippet child({ props })}
						<button
							{...props}
							type="button"
							class="flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-muted-foreground hover:bg-accent hover:text-foreground data-[state=open]:bg-accent"
							aria-label="Advanced search"
							title="Advanced search"
							data-testid="wm-search-advanced"
						>
							<SlidersHorizontal class="h-4 w-4" />
						</button>
					{/snippet}
				</Popover.Trigger>
				<Popover.Content align="end" sideOffset={10} class="w-[min(36rem,calc(100vw-2rem))] p-4" data-testid="wm-search-panel">
					{#if advancedOpen}
						<SearchAdvanced query={text} {folder} {folders} onsearch={runAdvanced} />
					{/if}
				</Popover.Content>
			</Popover.Root>
		{/if}
	</div>

	{#if listOpen}
		<ul
			id="wm-search-suggestions"
			role="listbox"
			aria-label="Search suggestions"
			class="absolute inset-x-0 top-full z-50 max-h-80 overflow-y-auto rounded-b-[1.25rem] border border-t-0 bg-popover py-1 text-popover-foreground shadow-lg"
			data-testid="wm-search-suggestions"
		>
			{#if !text.trim() && recent.length}
				<li class="flex items-center justify-between px-4 pb-1 pt-1.5 text-xs text-muted-foreground" role="presentation">
					Recent searches
					<button type="button" class="hover:text-foreground hover:underline" onmousedown={(e) => e.preventDefault()} onclick={forgetRecent}>Clear</button>
				</li>
			{/if}
			{#each suggestions as s, i (s.id)}
				{@const Icon = ICON[s.kind]}
				<!-- Keyboard selection is on the combobox input (aria-activedescendant). -->
				<!-- svelte-ignore a11y_click_events_have_key_events -->
				<li
					id="wm-sugg-{i}"
					role="option"
					aria-selected={i === active}
					class={cn('flex cursor-pointer items-center gap-3 px-4 py-1.5 text-sm', i === active ? 'bg-accent text-accent-foreground' : 'hover:bg-accent/60')}
					onmousedown={(e) => e.preventDefault()}
					onclick={() => apply(s)}
					data-testid="wm-search-suggestion"
				>
					<Icon class="h-3.5 w-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
					<span class="min-w-0 truncate font-mono text-[13px]">{s.label}</span>
					{#if s.detail}<span class="ml-auto min-w-0 truncate pl-2 text-xs text-muted-foreground">{s.detail}</span>{/if}
				</li>
			{/each}
		</ul>
	{/if}
</div>

{#if phone.current}
	<Sheet.Root bind:open={advancedOpen}>
		<Sheet.Content side="bottom" class="max-h-[92dvh] gap-0 overflow-y-auto rounded-t-2xl p-4 pb-[max(1rem,env(safe-area-inset-bottom))]" data-testid="wm-search-sheet">
			<Sheet.Header class="mb-3 p-0">
				<Sheet.Title class="text-base">Advanced search</Sheet.Title>
				<Sheet.Description class="sr-only">Build a search from fields</Sheet.Description>
			</Sheet.Header>
			{#if advancedOpen}
				<SearchAdvanced query={text} {folder} {folders} onsearch={runAdvanced} oncancel={() => (advancedOpen = false)} />
			{/if}
		</Sheet.Content>
	</Sheet.Root>
{/if}
