<script lang="ts">
	// Built-in database client: tables on the left; for a table, its data
	// (page / sort / filter / edit) and structure; an SQL editor; import and
	// export. Works for MySQL and PostgreSQL; replaces phpMyAdmin (old
	// /phpmyadmin links redirect to /databases). Ported from Amira Pro.
	import { untrack } from 'svelte';
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { toast } from 'svelte-sonner';
	import {
		dbClientApi,
		formatBytes,
		MAX_IMPORT_MB,
		type Cell,
		type ClientDatabase,
		type FilterOp,
		type RowsPage,
		type Structure,
		type TableInfo
	} from '$lib/api/db-client';
	import ResultGrid from '$lib/components/db-client/result-grid.svelte';
	import RowEditor from '$lib/components/db-client/row-editor.svelte';
	import SqlEditor from '$lib/components/db-client/sql-editor.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Progress } from '$lib/components/ui/progress';
	import * as Select from '$lib/components/ui/select';
	import * as Tabs from '$lib/components/ui/tabs';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Alert from '$lib/components/ui/alert';
	import ArrowLeft from '@lucide/svelte/icons/arrow-left';
	import Database from '@lucide/svelte/icons/database';
	import Table2 from '@lucide/svelte/icons/table-2';
	import Eye from '@lucide/svelte/icons/eye';
	import SquareTerminal from '@lucide/svelte/icons/square-terminal';
	import Search from '@lucide/svelte/icons/search';
	import RefreshCw from '@lucide/svelte/icons/refresh-cw';
	import Plus from '@lucide/svelte/icons/plus';
	import Download from '@lucide/svelte/icons/download';
	import Upload from '@lucide/svelte/icons/upload';
	import ChevronLeft from '@lucide/svelte/icons/chevron-left';
	import ChevronRight from '@lucide/svelte/icons/chevron-right';
	import Loader2 from '@lucide/svelte/icons/loader-circle';
	import AlertCircle from '@lucide/svelte/icons/circle-alert';
	import X from '@lucide/svelte/icons/x';
	import KeyRound from '@lucide/svelte/icons/key-round';

	let dbId = $derived(page.params.id ?? '');

	let databases = $state<ClientDatabase[]>([]);
	let current = $derived(databases.find((d) => d.id === dbId));
	let tables = $state<TableInfo[]>([]);
	let tablesLoading = $state(true);
	let tablesError = $state('');
	let tableSearch = $state('');

	/** null = SQL editor */
	let selected = $state<TableInfo | null>(null);
	let tab = $state<'data' | 'structure'>('data');
	let sqlSeed = $state('');

	// Data view state
	let data = $state<RowsPage | null>(null);
	let dataLoading = $state(false);
	let dataError = $state('');
	let pageNo = $state(0);
	let pageSize = $state(50);
	let sort = $state<string | null>(null);
	let desc = $state(false);
	let filterColumn = $state('');
	let filterOp = $state<FilterOp>('contains');
	let filterValue = $state('');
	let appliedFilter = $state<{ column: string; op: FilterOp; value: string } | null>(null);

	let structure = $state<Structure | null>(null);

	// Edit state
	let editorOpen = $state(false);
	let editingRow = $state<Cell[] | null>(null);
	let deleteRow = $state<Cell[] | null>(null);
	let deleteOpen = $state(false);

	// Import / export
	let importOpen = $state(false);
	let importFile = $state<File | null>(null);
	let importPct = $state(0);
	let importing = $state(false);
	let importResult = $state<{ ok: boolean; output: string } | null>(null);
	let exporting = $state(false);

	const OPS: { value: FilterOp; label: string }[] = [
		{ value: 'contains', label: 'contains' },
		{ value: 'equals', label: '=' },
		{ value: 'not_equals', label: '≠' },
		{ value: 'starts_with', label: 'starts with' },
		{ value: 'gt', label: '>' },
		{ value: 'lt', label: '<' },
		{ value: 'is_null', label: 'is NULL' },
		{ value: 'not_null', label: 'is not NULL' }
	];

	let filteredTables = $derived(
		tables.filter((t) => !tableSearch || t.name.toLowerCase().includes(tableSearch.toLowerCase()))
	);
	let showSchema = $derived(new Set(tables.map((t) => t.schema)).size > 1);
	let pages = $derived(data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1);
	let canEdit = $derived(!!data && data.primary_key.length > 0 && selected?.kind === 'table');

	function qualified(t: TableInfo): string {
		if (current?.db_type === 'postgresql') {
			const q = (s: string) => (/^[a-z_][a-z0-9_]*$/.test(s) ? s : `"${s.replace(/"/g, '""')}"`);
			return t.schema === 'public' ? q(t.name) : `${q(t.schema)}.${q(t.name)}`;
		}
		return /^[A-Za-z_][A-Za-z0-9_]*$/.test(t.name) ? t.name : `\`${t.name.replace(/`/g, '``')}\``;
	}

	async function loadDatabases() {
		try {
			databases = await dbClientApi.databases();
		} catch (e) {
			toast.error(e instanceof Error ? e.message : 'Could not load databases');
		}
	}

	async function loadTables() {
		tablesLoading = true;
		tablesError = '';
		try {
			tables = await dbClientApi.tables(dbId);
			if (selected) selected = tables.find((t) => t.name === selected!.name && t.schema === selected!.schema) ?? null;
		} catch (e) {
			tablesError = e instanceof Error ? e.message : 'Could not open the database';
			tables = [];
		} finally {
			tablesLoading = false;
		}
	}

	// Quick clicks (sort twice, next page…) start overlapping requests; only
	// the newest may update the grid, or a late older answer would win.
	let dataSeq = 0;

	async function loadData() {
		if (!selected) return;
		const seq = ++dataSeq;
		dataLoading = true;
		dataError = '';
		try {
			const result = await dbClientApi.rows(dbId, selected.name, {
				schema: selected.schema || undefined,
				page: pageNo,
				page_size: pageSize,
				sort: sort ?? undefined,
				desc,
				filter_column: appliedFilter?.column,
				filter_op: appliedFilter?.op,
				filter_value: appliedFilter?.value
			});
			if (seq === dataSeq) data = result;
		} catch (e) {
			if (seq === dataSeq) {
				dataError = e instanceof Error ? e.message : 'Could not load rows';
				data = null;
			}
		} finally {
			if (seq === dataSeq) dataLoading = false;
		}
	}

	async function loadStructure() {
		if (!selected) return;
		try {
			structure = await dbClientApi.structure(dbId, selected.name, selected.schema || undefined);
		} catch (e) {
			toast.error(e instanceof Error ? e.message : 'Could not load the structure');
		}
	}

	// Database changed (route param): reset and load.
	$effect(() => {
		void dbId;
		untrack(() => {
			selected = null;
			data = null;
			structure = null;
			loadDatabases();
			loadTables();
		});
	});

	function openTable(t: TableInfo) {
		selected = t;
		tab = 'data';
		pageNo = 0;
		sort = null;
		desc = false;
		appliedFilter = null;
		filterColumn = '';
		filterValue = '';
		structure = null;
		data = null;
		loadData();
		loadStructure();
	}

	function openSql(seed = '') {
		selected = null;
		sqlSeed = seed;
	}

	function toggleSort(col: string) {
		if (sort === col) {
			if (desc) {
				sort = null;
				desc = false;
			} else desc = true;
		} else {
			sort = col;
			desc = false;
		}
		pageNo = 0;
		loadData();
	}

	function applyFilter() {
		if (!filterColumn) return;
		appliedFilter = { column: filterColumn, op: filterOp, value: filterValue };
		pageNo = 0;
		loadData();
	}

	function clearFilter() {
		appliedFilter = null;
		filterValue = '';
		pageNo = 0;
		loadData();
	}

	function keyOf(row: Cell[]): Record<string, Cell> {
		const key: Record<string, Cell> = {};
		data?.primary_key.forEach((k) => {
			const i = data!.columns.findIndex((c) => c.name === k);
			key[k] = row[i];
		});
		return key;
	}

	async function saveRow(values: Record<string, Cell>) {
		if (!selected) return;
		if (editingRow) {
			await dbClientApi.changeRow(dbId, selected.name, 'update', {
				schema: selected.schema || undefined,
				key: keyOf(editingRow),
				values
			});
			toast.success('Row saved');
		} else {
			await dbClientApi.changeRow(dbId, selected.name, 'insert', { schema: selected.schema || undefined, values });
			toast.success('Row added');
		}
		await loadData();
	}

	async function confirmDelete() {
		if (!selected || !deleteRow) return;
		try {
			await dbClientApi.changeRow(dbId, selected.name, 'delete', {
				schema: selected.schema || undefined,
				key: keyOf(deleteRow)
			});
			toast.success('Row deleted');
			await loadData();
		} catch (e) {
			toast.error(e instanceof Error ? e.message : 'Could not delete the row');
		} finally {
			deleteRow = null;
		}
	}

	async function doExport() {
		if (!current) return;
		exporting = true;
		try {
			await dbClientApi.exportSql(dbId, current.name);
		} catch (e) {
			toast.error(e instanceof Error ? e.message : 'Export failed');
		} finally {
			exporting = false;
		}
	}

	async function doImport() {
		if (!importFile) return;
		if (importFile.size > MAX_IMPORT_MB * 1024 * 1024) {
			importResult = {
				ok: false,
				output: `The file is larger than ${MAX_IMPORT_MB} MB. Import big dumps from the terminal (mysql / psql) instead.`
			};
			return;
		}
		importing = true;
		importPct = 0;
		importResult = null;
		try {
			const r = await dbClientApi.importSql(dbId, importFile, (p) => (importPct = p));
			importResult = r;
			if (r.ok) toast.success('Import finished');
			await loadTables();
			if (selected) await loadData();
		} catch (e) {
			importResult = { ok: false, output: e instanceof Error ? e.message : 'Import failed' };
		} finally {
			importing = false;
		}
	}

	function completions() {
		const out: { label: string; detail?: string; kind: 'table' | 'column' }[] = tables.map((t) => ({
			label: t.name,
			detail: t.kind,
			kind: 'table' as const
		}));
		structure?.columns.forEach((c) => out.push({ label: c.name, detail: `${selected?.name}.${c.type}`, kind: 'column' }));
		return out;
	}
</script>

<svelte:head>
	<title>{pageTitle(`${current?.name ?? 'Database'} · Database manager`, $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-4">
	<!-- Header -->
	<div class="flex flex-wrap items-center gap-3">
		<Button variant="ghost" size="sm" href="/databases"><ArrowLeft class="mr-1 h-4 w-4" />Databases</Button>
		<Database class="h-5 w-5 text-muted-foreground" />
		<Select.Root type="single" value={dbId} onValueChange={(v) => v && v !== dbId && goto(`/databases/${v}`)}>
			<Select.Trigger class="w-[min(320px,70vw)] font-mono" aria-label="Database">
				<span class="truncate">{current?.name ?? 'Database'}</span>
			</Select.Trigger>
			<Select.Content>
				{#each databases as d (d.id)}
					<Select.Item value={d.id} label={d.name}>
						<span class="font-mono">{d.name}</span>
						<span class="ml-2 text-xs text-muted-foreground">{d.db_type === 'mysql' ? 'MySQL' : 'PostgreSQL'}</span>
					</Select.Item>
				{/each}
			</Select.Content>
		</Select.Root>
		{#if current}
			<Badge variant="secondary">{current.db_type === 'mysql' ? 'MySQL' : 'PostgreSQL'}</Badge>
			<span class="hidden text-sm text-muted-foreground md:inline">{current.owner}</span>
		{/if}
		<div class="ml-auto flex gap-2">
			<Button variant="outline" size="sm" onclick={() => { importOpen = true; importResult = null; importFile = null; }}>
				<Upload class="mr-1 h-4 w-4" />Import
			</Button>
			<Button variant="outline" size="sm" onclick={doExport} disabled={exporting}>
				{#if exporting}<Loader2 class="mr-1 h-4 w-4 animate-spin" />{:else}<Download class="mr-1 h-4 w-4" />{/if}Export
			</Button>
		</div>
	</div>

	{#if tablesError}
		<Alert.Root variant="destructive"><AlertCircle class="h-4 w-4" /><Alert.Description>{tablesError}</Alert.Description></Alert.Root>
	{/if}

	<div class="flex flex-col gap-4 lg:flex-row">
		<!-- Tables -->
		<aside class="w-full shrink-0 space-y-2 rounded-lg border p-2 lg:w-64">
			<button
				class="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-sm font-medium {selected === null
					? 'bg-primary/10 text-primary'
					: 'hover:bg-accent'}"
				onclick={() => openSql()}
			>
				<SquareTerminal class="h-4 w-4" />SQL editor
			</button>
			<div class="relative">
				<Search class="absolute left-2 top-2.5 h-3.5 w-3.5 text-muted-foreground" />
				<Input bind:value={tableSearch} placeholder="Find a table" class="h-8 pl-7 text-sm" />
			</div>
			<div class="flex items-center justify-between px-1 text-xs text-muted-foreground">
				<span>{tables.length} table{tables.length === 1 ? '' : 's'}</span>
				<button class="rounded p-1 hover:bg-accent" onclick={loadTables} aria-label="Refresh tables"><RefreshCw class="h-3 w-3 {tablesLoading ? 'animate-spin' : ''}" /></button>
			</div>
			<ul class="max-h-[60vh] space-y-0.5 overflow-y-auto">
				{#if tablesLoading && tables.length === 0}
					{#each [1, 2, 3] as i (i)}<li><Skeleton class="h-7 w-full" /></li>{/each}
				{:else if tables.length === 0}
					<li class="px-2 py-4 text-center text-xs text-muted-foreground">No tables yet. Create one in the SQL editor or import a .sql file.</li>
				{/if}
				{#each filteredTables as t (t.schema + '.' + t.name)}
					<li>
						<button
							class="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm {selected?.name === t.name && selected?.schema === t.schema
								? 'bg-primary/10 text-primary'
								: 'hover:bg-accent'}"
							onclick={() => openTable(t)}
							title="{t.name} · {formatBytes(t.size_bytes)}"
						>
							{#if t.kind === 'view'}<Eye class="h-3.5 w-3.5 shrink-0 text-muted-foreground" />{:else}<Table2 class="h-3.5 w-3.5 shrink-0 text-muted-foreground" />{/if}
							<span class="min-w-0 flex-1 truncate font-mono text-xs">{showSchema && t.schema !== 'public' ? `${t.schema}.` : ''}{t.name}</span>
							{#if t.rows_estimate !== null}<span class="shrink-0 text-[10px] tabular-nums text-muted-foreground">{t.rows_estimate.toLocaleString()}</span>{/if}
						</button>
					</li>
				{/each}
			</ul>
		</aside>

		<!-- Main -->
		<section class="min-w-0 flex-1">
			{#if selected === null}
				{#if current}
					<SqlEditor dbId={dbId} engine={current.db_type} {completions} onChanged={loadTables} initialSql={sqlSeed} />
				{/if}
			{:else}
				<div class="space-y-3">
					<div class="flex flex-wrap items-center gap-2">
						<h2 class="font-mono text-lg font-semibold">{selected.name}</h2>
						<Badge variant="outline">{selected.kind}</Badge>
						{#if selected.size_bytes !== null}<span class="text-xs text-muted-foreground">{formatBytes(selected.size_bytes)}</span>{/if}
						<div class="ml-auto flex gap-2">
							<Button variant="outline" size="sm" onclick={() => openSql(`SELECT * FROM ${qualified(selected!)} LIMIT 100;`)}>
								<SquareTerminal class="mr-1 h-4 w-4" />Query
							</Button>
							{#if canEdit}
								<Button size="sm" onclick={() => { editingRow = null; editorOpen = true; }}><Plus class="mr-1 h-4 w-4" />Add row</Button>
							{/if}
						</div>
					</div>

					<Tabs.Root bind:value={tab}>
						<Tabs.List>
							<Tabs.Trigger value="data">Data</Tabs.Trigger>
							<Tabs.Trigger value="structure">Structure</Tabs.Trigger>
						</Tabs.List>

						<Tabs.Content value="data" class="space-y-3">
							<!-- Filter -->
							<div class="flex flex-wrap items-center gap-2">
								<Select.Root type="single" value={filterColumn} onValueChange={(v) => (filterColumn = v ?? '')}>
									<Select.Trigger class="h-8 w-44 text-sm" aria-label="Filter column">
										<span class="truncate font-mono text-xs">{filterColumn || 'Filter column…'}</span>
									</Select.Trigger>
									<Select.Content>
										{#each data?.columns ?? structure?.columns ?? [] as c (c.name)}
											<Select.Item value={c.name} label={c.name}><span class="font-mono text-xs">{c.name}</span></Select.Item>
										{/each}
									</Select.Content>
								</Select.Root>
								<Select.Root type="single" value={filterOp} onValueChange={(v) => (filterOp = (v as FilterOp) || 'contains')}>
									<Select.Trigger class="h-8 w-32 text-sm" aria-label="Filter operator">
										<span>{OPS.find((o) => o.value === filterOp)?.label}</span>
									</Select.Trigger>
									<Select.Content>
										{#each OPS as o (o.value)}<Select.Item value={o.value} label={o.label}>{o.label}</Select.Item>{/each}
									</Select.Content>
								</Select.Root>
								{#if filterOp !== 'is_null' && filterOp !== 'not_null'}
									<Input
										bind:value={filterValue}
										placeholder="Value"
										class="h-8 w-48 text-sm"
										onkeydown={(e) => e.key === 'Enter' && applyFilter()}
									/>
								{/if}
								<Button size="sm" variant="secondary" onclick={applyFilter} disabled={!filterColumn}>Filter</Button>
								{#if appliedFilter}
									<Button size="sm" variant="ghost" onclick={clearFilter}><X class="mr-1 h-3.5 w-3.5" />Clear</Button>
								{/if}
								<Button size="sm" variant="ghost" class="ml-auto" onclick={loadData} aria-label="Refresh rows">
									<RefreshCw class="h-4 w-4 {dataLoading ? 'animate-spin' : ''}" />
								</Button>
							</div>

							{#if dataError}
								<Alert.Root variant="destructive"><AlertCircle class="h-4 w-4" /><Alert.Description>{dataError}</Alert.Description></Alert.Root>
							{:else if !data}
								<Skeleton class="h-48 w-full" />
							{:else}
								{#if !canEdit && selected.kind === 'table'}
									<p class="text-xs text-muted-foreground">This table has no primary key, so rows can be viewed but not edited here — use the SQL editor to change them.</p>
								{/if}
								<div class="max-h-[60vh] overflow-auto {dataLoading ? 'opacity-60' : ''}">
									<ResultGrid
										label="Table rows"
										columns={data.columns}
										rows={data.rows}
										{sort}
										{desc}
										onSort={toggleSort}
										onEdit={canEdit ? (r) => { editingRow = r; editorOpen = true; } : undefined}
										onDelete={canEdit ? (r) => { deleteRow = r; deleteOpen = true; } : undefined}
										emptyText={appliedFilter ? 'No rows match the filter' : 'This table is empty'}
									/>
								</div>
								<div class="flex flex-wrap items-center gap-3 text-sm">
									<span class="text-muted-foreground">
										{data.total.toLocaleString()}{data.total_is_estimate ? '+' : ''} row{data.total === 1 ? '' : 's'}{appliedFilter ? ' match' : ''}
									</span>
									<div class="ml-auto flex items-center gap-2">
										<Select.Root type="single" value={String(pageSize)} onValueChange={(v) => { pageSize = Number(v) || 50; pageNo = 0; loadData(); }}>
											<Select.Trigger class="h-8 w-24 text-xs" aria-label="Rows per page"><span>{pageSize} / page</span></Select.Trigger>
											<Select.Content>
												{#each [25, 50, 100, 250, 500] as n (n)}<Select.Item value={String(n)} label="{n} / page">{n} / page</Select.Item>{/each}
											</Select.Content>
										</Select.Root>
										<Button variant="outline" size="icon" class="h-8 w-8" disabled={pageNo === 0 || dataLoading} onclick={() => { pageNo -= 1; loadData(); }} aria-label="Previous page">
											<ChevronLeft class="h-4 w-4" />
										</Button>
										<span class="tabular-nums">Page {pageNo + 1} of {pages.toLocaleString()}</span>
										<Button variant="outline" size="icon" class="h-8 w-8" disabled={pageNo + 1 >= pages || dataLoading} onclick={() => { pageNo += 1; loadData(); }} aria-label="Next page">
											<ChevronRight class="h-4 w-4" />
										</Button>
									</div>
								</div>
							{/if}
						</Tabs.Content>

						<Tabs.Content value="structure" class="space-y-4">
							{#if !structure}
								<Skeleton class="h-40 w-full" />
							{:else}
								<div class="overflow-x-auto rounded-md border">
									<table class="w-full text-sm">
										<thead class="bg-muted/60 text-left">
											<tr>
												<th class="px-3 py-2 font-medium">Column</th>
												<th class="px-3 py-2 font-medium">Type</th>
												<th class="px-3 py-2 font-medium">Null</th>
												<th class="px-3 py-2 font-medium">Default</th>
												<th class="px-3 py-2 font-medium">Extra</th>
											</tr>
										</thead>
										<tbody>
											{#each structure.columns as c (c.name)}
												<tr class="border-t">
													<td class="px-3 py-1.5 font-mono text-xs">
														<span class="inline-flex items-center gap-1">{#if c.primary_key}<KeyRound class="h-3 w-3 text-amber-500" />{/if}{c.name}</span>
													</td>
													<td class="px-3 py-1.5 font-mono text-xs">{c.type}</td>
													<td class="px-3 py-1.5 text-xs">{c.nullable ? 'yes' : 'no'}</td>
													<td class="px-3 py-1.5 font-mono text-xs text-muted-foreground">{c.default ?? '—'}</td>
													<td class="px-3 py-1.5 text-xs text-muted-foreground">{c.extra ?? ''}</td>
												</tr>
											{/each}
										</tbody>
									</table>
								</div>
								<div class="grid gap-4 md:grid-cols-2">
									<div class="space-y-2">
										<h3 class="text-sm font-medium">Indexes</h3>
										{#each structure.indexes as ix (ix.name)}
											<div class="rounded-md border px-3 py-2"><p class="font-mono text-xs font-medium">{ix.name}</p><p class="break-all font-mono text-xs text-muted-foreground">{ix.definition}</p></div>
										{:else}<p class="text-xs text-muted-foreground">No indexes.</p>{/each}
									</div>
									<div class="space-y-2">
										<h3 class="text-sm font-medium">Foreign keys</h3>
										{#each structure.foreign_keys as fk (fk.name)}
											<div class="rounded-md border px-3 py-2"><p class="font-mono text-xs font-medium">{fk.name}</p><p class="break-all font-mono text-xs text-muted-foreground">{fk.definition}</p></div>
										{:else}<p class="text-xs text-muted-foreground">No foreign keys.</p>{/each}
									</div>
								</div>
							{/if}
						</Tabs.Content>
					</Tabs.Root>
				</div>
			{/if}
		</section>
	</div>
</div>

{#if data}
	<RowEditor bind:open={editorOpen} columns={data.columns} row={editingRow} onSubmit={saveRow} />
{/if}

<ConfirmDialog
	bind:open={deleteOpen}
	title="Delete this row?"
	description="The row is removed from {selected?.name ?? 'the table'} immediately. This cannot be undone."
	confirmLabel="Delete row"
	onConfirm={confirmDelete}
/>

<Dialog.Root bind:open={importOpen}>
	<Dialog.Content class="sm:max-w-lg">
		<Dialog.Header>
			<Dialog.Title>Import into {current?.name}</Dialog.Title>
			<Dialog.Description>Run a .sql file (or .sql.gz) against this database — for example a backup or an export from another host.</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-3">
			<Input type="file" accept=".sql,.gz,.sql.gz,application/sql,application/gzip" onchange={(e) => (importFile = (e.currentTarget as HTMLInputElement).files?.[0] ?? null)} disabled={importing} />
			<p class="text-xs text-muted-foreground">Statements run in order and stop at the first error. Tables that already exist are not replaced unless the file drops them first. A dump of a PostGIS database needs PostGIS switched on for this database first. Up to {MAX_IMPORT_MB} MB.</p>
			{#if importing}
				<Progress value={importPct} />
				<p class="text-xs text-muted-foreground">{importPct < 100 ? `Uploading… ${importPct}%` : 'Running the statements…'}</p>
			{/if}
			{#if importResult}
				<Alert.Root variant={importResult.ok ? 'default' : 'destructive'}>
					<AlertCircle class="h-4 w-4" />
					<Alert.Description class="whitespace-pre-wrap font-mono text-xs">{importResult.output}</Alert.Description>
				</Alert.Root>
			{/if}
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (importOpen = false)} disabled={importing}>Close</Button>
			<Button onclick={doImport} disabled={!importFile || importing}>
				{#if importing}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{/if}Import
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
