<script lang="ts">
	// SQL editor: Monaco (SQL highlighting, table/column autocomplete,
	// Ctrl+Enter runs), read-only by default with an "Allow changes" switch,
	// one result card per statement, CSV download, per-database history.
	import { untrack } from 'svelte';
	import { dbClientApi, type ResultSet } from '$lib/api/db-client';
	import MonacoEditor from '$lib/components/files/monaco-editor.svelte';
	import ResultGrid from './result-grid.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Switch } from '$lib/components/ui/switch';
	import { Label } from '$lib/components/ui/label';
	import * as Alert from '$lib/components/ui/alert';
	import * as Popover from '$lib/components/ui/popover';
	import Play from '@lucide/svelte/icons/play';
	import Loader2 from '@lucide/svelte/icons/loader-circle';
	import History from '@lucide/svelte/icons/history';
	import Download from '@lucide/svelte/icons/download';
	import AlertCircle from '@lucide/svelte/icons/circle-alert';
	import ShieldCheck from '@lucide/svelte/icons/shield-check';

	interface Props {
		dbId: string;
		engine: 'mysql' | 'postgresql';
		completions: () => { label: string; detail?: string; kind: 'table' | 'column' }[];
		/** Called after statements that may have changed tables. */
		onChanged?: () => void;
		/** Text to put in the editor (e.g. "SELECT * FROM t"). */
		initialSql?: string;
	}
	let { dbId, engine, completions, onChanged, initialSql = '' }: Props = $props();

	const historyKey = $derived(`amira-sql-history:${dbId}`);
	let sql = $state('');
	let allowChanges = $state(false);
	let running = $state(false);
	let results = $state<ResultSet[]>([]);
	let error = $state('');
	let history = $state<string[]>([]);

	// Database changed: load its history and a starting statement. Only
	// dbId/historyKey are dependencies (reading the state written here would
	// re-run the effect forever).
	$effect(() => {
		const key = historyKey;
		untrack(() => {
			let saved: string[] = [];
			try {
				saved = JSON.parse(localStorage.getItem(key) ?? '[]');
			} catch {
				saved = [];
			}
			history = saved;
			sql =
				initialSql ||
				saved[0] ||
				(engine === 'mysql' ? 'SHOW TABLES;' : "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public';");
			results = [];
			error = '';
		});
	});

	$effect(() => {
		const seed = initialSql;
		if (seed) untrack(() => (sql = seed));
	});

	function remember(text: string) {
		const t = text.trim();
		if (!t) return;
		history = [t, ...history.filter((h) => h !== t)].slice(0, 20);
		try {
			localStorage.setItem(historyKey, JSON.stringify(history));
		} catch {
			// storage unavailable: history just isn't kept
		}
	}

	async function run() {
		if (running || !sql.trim()) return;
		running = true;
		error = '';
		results = [];
		try {
			const r = await dbClientApi.query(dbId, sql, !allowChanges);
			results = r.results;
			remember(sql);
			if (allowChanges) onChanged?.();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Query failed';
		} finally {
			running = false;
		}
	}

	function csv(rs: ResultSet) {
		const esc = (v: string | null) => (v === null ? '' : /[",\n\r]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v);
		const text = [rs.columns.map((c) => esc(c.name)).join(','), ...rs.rows.map((r) => r.map(esc).join(','))].join('\r\n');
		const a = document.createElement('a');
		a.href = URL.createObjectURL(new Blob([text], { type: 'text/csv' }));
		a.download = 'query-result.csv';
		a.click();
		URL.revokeObjectURL(a.href);
	}
</script>

<div class="space-y-3">
	<div class="overflow-hidden rounded-md border">
		{#key dbId}
			<MonacoEditor bind:value={sql} language="sql" onRun={run} {completions} height="220px" />
		{/key}
	</div>
	<div class="flex flex-wrap items-center gap-3">
		<Button onclick={run} disabled={running || !sql.trim()}>
			{#if running}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{:else}<Play class="mr-2 h-4 w-4" />{/if}Run
			<span class="ml-2 hidden text-xs opacity-70 sm:inline">Ctrl+Enter</span>
		</Button>
		<div class="flex items-center gap-2">
			<Switch id="allow-changes" bind:checked={allowChanges} />
			<Label for="allow-changes" class="text-sm">Allow changes</Label>
		</div>
		{#if !allowChanges}
			<span class="flex items-center gap-1 text-xs text-muted-foreground"><ShieldCheck class="h-3.5 w-3.5" />Read-only: SELECT, SHOW, EXPLAIN…</span>
		{:else}
			<span class="text-xs text-amber-600 dark:text-amber-400">Statements that change data run immediately and cannot be undone.</span>
		{/if}
		{#if history.length}
			<Popover.Root>
				<Popover.Trigger>
					{#snippet child({ props })}
						<Button {...props} variant="ghost" size="sm" class="ml-auto"><History class="mr-1 h-4 w-4" />History</Button>
					{/snippet}
				</Popover.Trigger>
				<Popover.Content class="w-[min(560px,90vw)] p-1" align="end">
					<ul class="max-h-80 overflow-auto">
						{#each history as h, i (i)}
							<li>
								<Popover.Close class="w-full">
									<button class="w-full truncate rounded px-2 py-1.5 text-left font-mono text-xs hover:bg-accent" onclick={() => (sql = h)}>{h}</button>
								</Popover.Close>
							</li>
						{/each}
					</ul>
				</Popover.Content>
			</Popover.Root>
		{/if}
	</div>

	{#if error}
		<Alert.Root variant="destructive"><AlertCircle class="h-4 w-4" /><Alert.Description class="whitespace-pre-wrap">{error}</Alert.Description></Alert.Root>
	{/if}

	{#each results as rs, i (i)}
		<div class="space-y-2 rounded-md border p-3">
			<div class="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
				<code class="max-w-full truncate rounded bg-muted px-1.5 py-0.5">{rs.statement}</code>
				<span class="ml-auto">{rs.elapsed_ms} ms</span>
				{#if !rs.error}
					{#if rs.columns.length}
						<span>{rs.row_count.toLocaleString()} row{rs.row_count === 1 ? '' : 's'}{rs.truncated ? ` (first ${rs.rows.length.toLocaleString()} shown)` : ''}</span>
						<Button variant="ghost" size="sm" class="h-6 px-2" onclick={() => csv(rs)}><Download class="mr-1 h-3 w-3" />CSV</Button>
					{:else if rs.affected !== null}
						<span>{rs.affected.toLocaleString()} row{rs.affected === 1 ? '' : 's'} affected</span>
					{/if}
				{/if}
			</div>
			{#if rs.error}
				<p class="whitespace-pre-wrap text-sm text-destructive">{rs.error}</p>
			{:else if rs.columns.length}
				<div class="max-h-[420px] overflow-auto">
					<ResultGrid label="Query result" columns={rs.columns} rows={rs.rows} />
				</div>
			{:else}
				<p class="text-sm text-muted-foreground">Done.</p>
			{/if}
		</div>
	{/each}
</div>
