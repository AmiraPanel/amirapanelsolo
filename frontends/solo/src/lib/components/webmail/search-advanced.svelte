<script lang="ts">
	import { untrack } from 'svelte';
	import { ArrowLeft, CircleHelp, Search } from '@lucide/svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Checkbox } from '$lib/components/ui/checkbox';
	import type { WebmailFolder } from '$lib/api/webmail';
	import { folderLabel, folderTree } from '$lib/webmail/utils';
	import { ANYWHERE, SEARCH_TIPS, WITHIN, buildQuery, emptyAdvanced, parseAdvanced, type AdvancedSearch } from '$lib/webmail/search';

	/**
	 * Gmail-style advanced search. Opening it reads the fields back from the
	 * current query; "Search" writes the operator string into the search box
	 * (so people learn the syntax) and runs it.
	 */
	let {
		query,
		folder,
		folders,
		onsearch,
		oncancel
	}: {
		query: string;
		folder: WebmailFolder | undefined;
		folders: WebmailFolder[];
		onsearch: (q: string) => void;
		oncancel?: () => void;
	} = $props();

	let current = $derived(folder?.path ?? 'INBOX');
	let form = $state<AdvancedSearch>(untrack(() => parseAdvanced(query, folder?.path ?? 'INBOX')));
	let showTips = $state(false);
	let preview = $derived(buildQuery(form, current));
	let tree = $derived(folderTree(folders));

	function submit(e: SubmitEvent) {
		e.preventDefault();
		onsearch(preview);
	}

	function clear() {
		form = { ...emptyAdvanced(), folder: current };
	}

	const selectClass =
		'h-9 rounded-md border border-input bg-background px-2 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 dark:bg-input/30';
</script>

{#if showTips}
	<div class="space-y-3" data-testid="wm-search-tips">
		<div class="flex items-center gap-2">
			<Button variant="ghost" size="icon" class="h-8 w-8" onclick={() => (showTips = false)} aria-label="Back to advanced search">
				<ArrowLeft class="h-4 w-4" />
			</Button>
			<h2 class="text-sm font-semibold">Search tips</h2>
		</div>
		<p class="text-xs text-muted-foreground">Type these in the search box. Combine as many as you like; all must match unless you put OR between them.</p>
		<dl class="grid max-h-[55vh] grid-cols-1 gap-x-4 gap-y-2 overflow-y-auto text-sm sm:grid-cols-[max-content_1fr]">
			{#each SEARCH_TIPS as t (t.example)}
				<dt><code class="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{t.example}</code></dt>
				<dd class="text-muted-foreground sm:pt-0.5">{t.meaning}</dd>
			{/each}
		</dl>
	</div>
{:else}
	<form class="space-y-3" onsubmit={submit} data-testid="wm-search-advanced-form">
		<div class="grid grid-cols-[5.25rem_1fr] items-center gap-x-3 gap-y-2.5 sm:grid-cols-[6.5rem_1fr]">
			<Label for="wm-adv-from" class="text-sm font-normal text-muted-foreground">From</Label>
			<Input id="wm-adv-from" bind:value={form.from} autocomplete="off" placeholder="Name or address" />
			<Label for="wm-adv-to" class="text-sm font-normal text-muted-foreground">To</Label>
			<Input id="wm-adv-to" bind:value={form.to} autocomplete="off" placeholder="Name or address" />
			<Label for="wm-adv-subject" class="text-sm font-normal text-muted-foreground">Subject</Label>
			<Input id="wm-adv-subject" bind:value={form.subject} autocomplete="off" />
			<Label for="wm-adv-words" class="text-sm font-normal text-muted-foreground">Has the words</Label>
			<Input id="wm-adv-words" bind:value={form.words} autocomplete="off" placeholder={'invoice "exact phrase"'} />
			<Label for="wm-adv-not" class="text-sm font-normal text-muted-foreground">Doesn't have</Label>
			<Input id="wm-adv-not" bind:value={form.notWords} autocomplete="off" />

			<span class="text-sm text-muted-foreground" id="wm-adv-size-label">Size</span>
			<div class="flex min-w-0 flex-wrap gap-2" role="group" aria-labelledby="wm-adv-size-label">
				<select class="{selectClass} min-w-0 shrink" bind:value={form.sizeOp} aria-label="Size comparison">
					<option value="larger">greater than</option>
					<option value="smaller">less than</option>
				</select>
				<Input type="number" min="0" step="any" bind:value={form.size} class="w-20 min-w-0" aria-label="Size" />
				<select class="{selectClass} shrink-0" bind:value={form.sizeUnit} aria-label="Size unit">
					<option value="m">MB</option>
					<option value="k">KB</option>
				</select>
			</div>

			<span class="text-sm text-muted-foreground" id="wm-adv-date-label">Date within</span>
			<div class="flex min-w-0 flex-wrap items-center gap-2" role="group" aria-labelledby="wm-adv-date-label">
				<select class="{selectClass} min-w-0 shrink" bind:value={form.within} aria-label="Date window">
					<option value="">any time</option>
					{#each WITHIN as w (w.value)}<option value={w.value}>{w.label}</option>{/each}
				</select>
				<span class="text-sm text-muted-foreground">of</span>
				<Input type="date" bind:value={form.date} class="w-auto min-w-[9.5rem] flex-1" aria-label="Date" disabled={!form.within} />
			</div>

			<Label for="wm-adv-in" class="text-sm font-normal text-muted-foreground">Search in</Label>
			<select id="wm-adv-in" class="{selectClass} w-full" bind:value={form.folder}>
				<option value={ANYWHERE}>All mail</option>
				{#each tree as f (f.path)}
					<option value={f.path}>{'  '.repeat(f.depth)}{folderLabel(f)}</option>
				{/each}
			</select>

			{#if form.extra}
				<Label for="wm-adv-extra" class="text-sm font-normal text-muted-foreground">Other terms</Label>
				<Input id="wm-adv-extra" bind:value={form.extra} autocomplete="off" class="font-mono text-xs" />
			{/if}
		</div>

		<div class="flex flex-wrap gap-x-5 gap-y-2 pt-1">
			<Label class="flex items-center gap-2 text-sm font-normal">
				<Checkbox bind:checked={form.hasAttachment} data-testid="wm-adv-has-attachment" /> Has attachment
			</Label>
			<Label class="flex items-center gap-2 text-sm font-normal">
				<Checkbox bind:checked={form.unread} /> Unread only
			</Label>
			<Label class="flex items-center gap-2 text-sm font-normal">
				<Checkbox bind:checked={form.starred} /> Starred only
			</Label>
		</div>

		<p class="min-h-5 truncate rounded bg-muted/60 px-2 py-1 font-mono text-xs text-muted-foreground" title={preview} aria-live="polite">
			{preview || 'Fill in a field to build a search'}
		</p>

		<div class="flex items-center gap-2">
			<Button type="button" variant="ghost" size="icon" class="h-8 w-8" onclick={() => (showTips = true)} aria-label="Search tips" title="Search tips" data-testid="wm-search-tips-button">
				<CircleHelp class="h-4 w-4" />
			</Button>
			<span class="flex-1"></span>
			{#if oncancel}<Button type="button" variant="ghost" onclick={oncancel}>Cancel</Button>{/if}
			<Button type="button" variant="outline" onclick={clear} data-testid="wm-adv-clear">Clear</Button>
			<Button type="submit" disabled={!preview} data-testid="wm-adv-search"><Search class="h-4 w-4" /> Search</Button>
		</div>
	</form>
{/if}
