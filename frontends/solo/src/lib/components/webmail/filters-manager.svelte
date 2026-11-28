<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		ArrowDown,
		ArrowUp,
		ChevronDown,
		Copy,
		Filter,
		History,
		Loader2,
		Pencil,
		Plus,
		Power,
		RefreshCw,
		Trash2
	} from '@lucide/svelte';
	import * as ContextMenu from '$lib/components/ui/context-menu';
	import * as Alert from '$lib/components/ui/alert';
	import { Button } from '$lib/components/ui/button';
	import { Switch } from '$lib/components/ui/switch';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import FilterEditorDialog from './filter-editor-dialog.svelte';
	import { webmailApi, type FilterLimits, type FiltersResponse, type LegacyFilters, type MailFilter } from '$lib/api/webmail';
	import { MENU_PLACEMENT, folderLabel } from '$lib/webmail/utils';
	import { useMailStore } from '$lib/webmail/mail-store.svelte';
	import { cn } from '$lib/utils';
	import { copyName, filterSummary, forwardCount } from './filter-utils';

	const store = useMailStore();

	/** Used until the server answers (it always sends its own). */
	const FALLBACK_LIMITS: FilterLimits = { max_filters: 100, max_conditions: 20, max_actions: 10, max_forwards: 5, max_value_chars: 500 };

	let filters = $state<MailFilter[]>([]);
	let legacy = $state<LegacyFilters | null>(null);
	let limits = $state<FilterLimits>(FALLBACK_LIMITS);
	let loading = $state(true);
	let loadError = $state('');
	let busy = $state(false);
	let legacyBusy = $state(false);
	let legacyOpen = $state(false);

	let editorOpen = $state(false);
	/** Index being edited; -1 = new filter. */
	let editIndex = $state(-1);
	let deleteOpen = $state(false);
	let deleteIndex = $state(-1);

	let editing = $derived(editIndex >= 0 ? (filters[editIndex] ?? null) : null);
	let otherForwards = $derived(filters.reduce((n, f, i) => n + (i === editIndex ? 0 : forwardCount(f)), 0));
	let atLimit = $derived(filters.length >= limits.max_filters);

	function apply(res: FiltersResponse | undefined) {
		if (!res) return;
		filters = Array.isArray(res.filters) ? res.filters : [];
		legacy = res.legacy ?? null;
		if (res.limits) limits = res.limits;
	}

	async function load() {
		loadError = '';
		try {
			apply(await webmailApi.getFilters());
		} catch (err) {
			loadError = err instanceof Error ? err.message : 'Could not load the filters';
		} finally {
			loading = false;
		}
	}

	onMount(load);

	function folderName(path: string): string {
		if (!path) return '(no folder)';
		const f = store.folder(path);
		return f ? folderLabel(f) : `${path} (missing folder)`;
	}

	/**
	 * Save the whole ordered list; the server's answer replaces local state.
	 * Shows the change at once and puts the previous list back on failure.
	 */
	async function persist(next: MailFilter[], success: string): Promise<boolean> {
		const prev = $state.snapshot(filters) as MailFilter[];
		filters = next;
		busy = true;
		try {
			apply(await webmailApi.updateFilters($state.snapshot(next) as MailFilter[]));
			toast.success(success);
			return true;
		} catch (err) {
			filters = prev;
			toast.error(err instanceof Error ? err.message : 'Could not save the filters');
			void load();
			return false;
		} finally {
			busy = false;
		}
	}

	/** From the editor: throws so the dialog can show the server's message. */
	async function saveFromEditor(f: MailFilter) {
		const next = [...($state.snapshot(filters) as MailFilter[])];
		if (editIndex >= 0) next[editIndex] = f;
		else next.push(f);
		let res: FiltersResponse;
		try {
			res = await webmailApi.updateFilters(next);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not save the filter');
			throw err;
		}
		apply(res);
		toast.success(editIndex >= 0 ? `Filter “${f.name}” saved` : `Filter “${f.name}” created`);
	}

	function openEditor(i: number) {
		editIndex = i;
		editorOpen = true;
	}

	function move(i: number, delta: -1 | 1) {
		const j = i + delta;
		if (busy || j < 0 || j >= filters.length) return;
		const next = [...filters];
		[next[i], next[j]] = [next[j]!, next[i]!];
		void persist(next, `“${next[j]!.name}” moved ${delta < 0 ? 'up' : 'down'}`).then((ok) => {
			if (ok) focusArrow(j, delta);
		});
	}

	/** Keep keyboard focus on the moved row's arrow (or the other one at the ends). */
	function focusArrow(index: number, delta: -1 | 1) {
		requestAnimationFrame(() => {
			const row = list?.querySelectorAll<HTMLElement>('[data-testid="wm-filter-row"]')[index];
			const want = row?.querySelector<HTMLButtonElement>(`[data-testid="wm-filter-${delta < 0 ? 'up' : 'down'}"]`);
			const other = row?.querySelector<HTMLButtonElement>(`[data-testid="wm-filter-${delta < 0 ? 'down' : 'up'}"]`);
			(want && !want.disabled ? want : other)?.focus();
		});
	}

	function toggle(i: number, on: boolean) {
		const f = filters[i];
		if (!f || busy) return;
		if (on) {
			const extra = forwardCount({ enabled: true, actions: f.actions });
			const others = filters.reduce((n, x, k) => n + (k === i ? 0 : forwardCount(x)), 0);
			if (extra && others + extra > limits.max_forwards) {
				toast.error(`Your enabled filters can forward to at most ${limits.max_forwards} addresses in total. Turn another forwarding filter off first.`);
				return;
			}
		}
		const next = filters.map((x, k) => (k === i ? { ...x, enabled: on } : x));
		void persist(next, `“${f.name}” ${on ? 'turned on' : 'turned off'}`);
	}

	function duplicate(i: number) {
		const f = filters[i];
		if (!f || busy) return;
		if (atLimit) {
			toast.error(`You can have at most ${limits.max_filters} filters.`);
			return;
		}
		const copy: MailFilter = { ...($state.snapshot(f) as MailFilter), name: copyName(f.name) };
		delete copy.id;
		const others = filters.reduce((n, x) => n + forwardCount(x), 0);
		if (copy.enabled && others + forwardCount(copy) > limits.max_forwards) copy.enabled = false;
		const next = [...filters];
		next.splice(i + 1, 0, copy);
		void persist(next, copy.enabled || !f.enabled ? `“${copy.name}” added` : `“${copy.name}” added (off: forwarding limit reached)`);
	}

	function askDelete(i: number) {
		deleteIndex = i;
		deleteOpen = true;
	}

	async function confirmDelete() {
		const f = filters[deleteIndex];
		if (!f) return;
		const ok = await persist(
			filters.filter((_, k) => k !== deleteIndex),
			`Filter “${f.name}” deleted`
		);
		if (!ok) throw new Error('not deleted');
	}

	async function setLegacy(on: boolean) {
		if (!legacy) return;
		const prev = legacy.enabled;
		legacy = { ...legacy, enabled: on };
		legacyBusy = true;
		try {
			apply(await webmailApi.setLegacyFilters(on));
			toast.success(on ? 'Previous rules turned on' : 'Previous rules turned off');
		} catch (err) {
			if (legacy) legacy = { ...legacy, enabled: prev };
			toast.error(err instanceof Error ? err.message : 'Could not change the previous rules');
		} finally {
			legacyBusy = false;
		}
	}

	let list = $state<HTMLElement | null>(null);
</script>

<div class="space-y-4" data-testid="wm-filters">
	<div class="flex flex-wrap items-center justify-between gap-2">
		<p class="text-sm text-muted-foreground">
			{#if !loading && !loadError && filters.length > 0}
				{filters.length} filter{filters.length === 1 ? '' : 's'}, applied from top to bottom.
			{/if}
		</p>
		<Button
			onclick={() => openEditor(-1)}
			disabled={loading || !!loadError || atLimit}
			title={atLimit ? `At most ${limits.max_filters} filters` : undefined}
			data-testid="wm-filter-new"
		>
			<Plus class="h-4 w-4" /> New filter
		</Button>
	</div>

	{#if legacy}
		<Alert.Root data-testid="wm-filter-legacy">
			<History />
			<Alert.Title>Rules from your previous webmail</Alert.Title>
			<Alert.Description class="w-full space-y-3">
				<p>
					{#if legacy.enabled}
						Rules from your previous webmail (“{legacy.name}”) are still applied after your filters. Recreate them here as filters,
						then turn them off.
					{:else}
						Rules from your previous webmail (“{legacy.name}”) are turned off. Turn them back on if you still need them.
					{/if}
				</p>
				<div class="flex flex-wrap items-center gap-x-4 gap-y-2">
					<div class="flex items-center gap-2">
						<Switch
							id="wm-filter-legacy-on"
							bind:checked={() => legacy?.enabled ?? false, (v) => void setLegacy(v)}
							disabled={legacyBusy}
							data-testid="wm-filter-legacy-toggle"
						/>
						<label for="wm-filter-legacy-on" class="text-sm text-foreground">Apply the previous rules</label>
					</div>
					<button
						type="button"
						class="flex items-center gap-1 text-sm font-medium text-foreground hover:underline"
						aria-expanded={legacyOpen}
						aria-controls="wm-filter-legacy-script"
						onclick={() => (legacyOpen = !legacyOpen)}
						data-testid="wm-filter-legacy-show"
					>
						<ChevronDown class={cn('h-4 w-4 transition-transform', legacyOpen && 'rotate-180')} />
						{legacyOpen ? 'Hide the rules' : 'Show the rules'}
					</button>
				</div>
				{#if legacyOpen}
					<pre
						id="wm-filter-legacy-script"
						class="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-md border bg-muted/50 p-3 font-mono text-xs text-foreground"
						data-testid="wm-filter-legacy-script">{legacy.script}</pre>
				{/if}
			</Alert.Description>
		</Alert.Root>
	{/if}

	{#if loading}
		<div class="space-y-2" aria-busy="true">
			{#each Array(3) as _, i (i)}<Skeleton class="h-16 w-full" />{/each}
		</div>
	{:else if loadError}
		<EmptyState title="Could not load the filters" description={loadError}>
			{#snippet actions()}
				<Button variant="outline" size="sm" onclick={() => ((loading = true), load())}><RefreshCw class="h-3.5 w-3.5" /> Try again</Button>
			{/snippet}
		</EmptyState>
	{:else if filters.length === 0}
		<EmptyState
			icon={Filter}
			title="No filters yet"
			description="Filters sort incoming mail for you: move invoices to a folder, star mail from your boss, forward copies, or delete unwanted senders — on the server, even when webmail is closed."
		>
			{#snippet actions()}
				<Button variant="outline" size="sm" onclick={() => openEditor(-1)}><Plus class="h-4 w-4" /> Create your first filter</Button>
			{/snippet}
		</EmptyState>
	{:else}
		<ol class="divide-y rounded-lg border" bind:this={list} aria-busy={busy} aria-label="Filters, in the order they run">
			{#each filters as f, i (f.id ?? `new-${i}`)}
				<ContextMenu.Root>
					<ContextMenu.Trigger>
						{#snippet child({ props })}
							<li
								{...props}
								class={cn('flex items-center gap-2 px-2 py-2.5 outline-none sm:gap-3 sm:px-3', !f.enabled && 'bg-muted/30')}
								data-testid="wm-filter-row"
								data-name={f.name}
								data-enabled={f.enabled ? 'true' : 'false'}
							>
								<div class="flex shrink-0 flex-col">
									<Button
										variant="ghost"
										size="icon"
										class="h-7 w-7"
										disabled={busy || i === 0}
										onclick={() => move(i, -1)}
										aria-label="Move “{f.name}” up"
										title="Move up"
										data-testid="wm-filter-up"
									>
										<ArrowUp class="h-4 w-4" />
									</Button>
									<Button
										variant="ghost"
										size="icon"
										class="h-7 w-7"
										disabled={busy || i === filters.length - 1}
										onclick={() => move(i, 1)}
										aria-label="Move “{f.name}” down"
										title="Move down"
										data-testid="wm-filter-down"
									>
										<ArrowDown class="h-4 w-4" />
									</Button>
								</div>
								<button
									type="button"
									class="min-w-0 flex-1 rounded-sm text-left outline-none focus-visible:ring-2 focus-visible:ring-ring"
									onclick={() => openEditor(i)}
									aria-label="Edit filter “{f.name}”"
								>
									<p class={cn('truncate text-sm font-medium', !f.enabled && 'text-muted-foreground')}>
										<span class="mr-1 text-xs tabular-nums text-muted-foreground">{i + 1}.</span>{f.name}
										{#if !f.enabled}<span class="ml-1 text-xs font-normal">(off)</span>{/if}
									</p>
									<p class="line-clamp-2 text-xs text-muted-foreground sm:truncate" data-testid="wm-filter-summary">
										{filterSummary(f, folderName)}
									</p>
								</button>
								<Switch
									bind:checked={() => f.enabled, (v) => toggle(i, v)}
									disabled={busy}
									aria-label="{f.enabled ? 'Turn off' : 'Turn on'} “{f.name}”"
									data-testid="wm-filter-toggle"
								/>
								<Button
									variant="ghost"
									size="icon"
									class="h-8 w-8"
									disabled={busy}
									onclick={() => openEditor(i)}
									aria-label="Edit “{f.name}”"
									title="Edit"
									data-testid="wm-filter-edit"
								>
									<Pencil class="h-4 w-4" />
								</Button>
								<Button
									variant="ghost"
									size="icon"
									class="h-8 w-8 text-muted-foreground hover:text-destructive"
									disabled={busy}
									onclick={() => askDelete(i)}
									aria-label="Delete “{f.name}”"
									title="Delete"
									data-testid="wm-filter-delete"
								>
									<Trash2 class="h-4 w-4" />
								</Button>
							</li>
						{/snippet}
					</ContextMenu.Trigger>
					<ContextMenu.Content class="w-52 max-w-[calc(100vw-1rem)]" {...MENU_PLACEMENT} data-testid="wm-filter-menu">
						<ContextMenu.Item onSelect={() => openEditor(i)}><Pencil /> Edit</ContextMenu.Item>
						<ContextMenu.Item disabled={busy || atLimit} onSelect={() => duplicate(i)}><Copy /> Duplicate</ContextMenu.Item>
						<ContextMenu.Separator />
						<ContextMenu.Item disabled={busy || i === 0} onSelect={() => move(i, -1)}><ArrowUp /> Move up</ContextMenu.Item>
						<ContextMenu.Item disabled={busy || i === filters.length - 1} onSelect={() => move(i, 1)}><ArrowDown /> Move down</ContextMenu.Item>
						<ContextMenu.Item disabled={busy} onSelect={() => toggle(i, !f.enabled)}><Power /> {f.enabled ? 'Turn off' : 'Turn on'}</ContextMenu.Item>
						<ContextMenu.Separator />
						<ContextMenu.Item variant="destructive" disabled={busy} onSelect={() => askDelete(i)}><Trash2 /> Delete</ContextMenu.Item>
					</ContextMenu.Content>
				</ContextMenu.Root>
			{/each}
		</ol>
		{#if busy}
			<p class="flex items-center gap-1.5 text-xs text-muted-foreground" aria-live="polite"><Loader2 class="h-3.5 w-3.5 animate-spin" /> Saving…</p>
		{/if}
	{/if}
</div>

<FilterEditorDialog
	bind:open={editorOpen}
	filter={editing}
	{limits}
	ownEmail={store.email}
	{otherForwards}
	onsave={saveFromEditor}
/>

<ConfirmDialog
	bind:open={deleteOpen}
	title="Delete filter?"
	description={filters[deleteIndex] ? `“${filters[deleteIndex]!.name}” stops applying to new mail. Messages it already sorted stay where they are.` : ''}
	confirmLabel="Delete"
	onConfirm={confirmDelete}
/>
