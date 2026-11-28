<script lang="ts">
	// Grid for table rows and SQL results. Values arrive as text (or null);
	// numbers are right-aligned, NULL is shown dimmed, long values are cut
	// with the full text in a tooltip. Optional sortable headers and per-row
	// edit/delete actions (only when the table has a primary key).
	import type { Cell } from '$lib/api/db-client';
	import ArrowUp from '@lucide/svelte/icons/arrow-up';
	import ArrowDown from '@lucide/svelte/icons/arrow-down';
	import KeyRound from '@lucide/svelte/icons/key-round';
	import Pencil from '@lucide/svelte/icons/pencil';
	import Trash2 from '@lucide/svelte/icons/trash-2';
	import Copy from '@lucide/svelte/icons/copy';
	import { toast } from 'svelte-sonner';

	interface Props {
		columns: { name: string; type: string; primary_key?: boolean }[];
		rows: Cell[][];
		sort?: string | null;
		desc?: boolean;
		onSort?: (column: string) => void;
		onEdit?: (row: Cell[]) => void;
		onDelete?: (row: Cell[]) => void;
		emptyText?: string;
		/** Accessible name of the grid. */
		label?: string;
	}
	let { columns, rows, sort = null, desc = false, onSort, onEdit, onDelete, emptyText = 'No rows', label = 'Rows' }: Props = $props();

	const NUMERIC = /^(tiny|small|medium|big)?int|integer|serial|decimal|numeric|float|double|real|money|bigint|int[248]|float[48]|year/i;
	let numeric = $derived(columns.map((c) => NUMERIC.test(c.type)));
	let hasActions = $derived(!!(onEdit || onDelete));

	function display(v: Cell): string {
		if (v === null) return 'NULL';
		return v.length > 120 ? v.slice(0, 120) + '…' : v;
	}

	async function copyCell(v: Cell) {
		try {
			await navigator.clipboard.writeText(v ?? 'NULL');
			toast.success('Copied');
		} catch {
			// clipboard blocked: ignore
		}
	}
</script>

<div class="overflow-auto rounded-md border">
	<table class="w-full border-collapse text-sm" aria-label={label}>
		<thead class="sticky top-0 z-10 bg-muted/80 backdrop-blur">
			<tr>
				{#if hasActions}<th class="w-[72px] border-b px-2 py-2"></th>{/if}
				{#each columns as col, i (col.name + i)}
					<th class="whitespace-nowrap border-b px-3 py-2 text-left font-medium {numeric[i] ? 'text-right' : ''}">
						{#if onSort}
							<button
								class="inline-flex items-center gap-1 hover:text-primary"
								onclick={() => onSort?.(col.name)}
								title="Sort by {col.name}"
							>
								{#if col.primary_key}<KeyRound class="h-3 w-3 text-amber-500" />{/if}
								{col.name}
								{#if sort === col.name}
									{#if desc}<ArrowDown class="h-3 w-3" />{:else}<ArrowUp class="h-3 w-3" />{/if}
								{/if}
							</button>
						{:else}
							{col.name}
						{/if}
						<div class="text-[10px] font-normal lowercase text-muted-foreground">{col.type}</div>
					</th>
				{/each}
			</tr>
		</thead>
		<tbody>
			{#each rows as row, r (r)}
				<tr class="border-b last:border-0 hover:bg-muted/40">
					{#if hasActions}
						<td class="px-2 py-1">
							<div class="flex gap-0.5">
								{#if onEdit}
									<button class="rounded p-1 text-muted-foreground hover:bg-accent hover:text-foreground" onclick={() => onEdit?.(row)} aria-label="Edit row">
										<Pencil class="h-3.5 w-3.5" />
									</button>
								{/if}
								{#if onDelete}
									<button class="rounded p-1 text-muted-foreground hover:bg-destructive/10 hover:text-destructive" onclick={() => onDelete?.(row)} aria-label="Delete row">
										<Trash2 class="h-3.5 w-3.5" />
									</button>
								{/if}
							</div>
						</td>
					{/if}
					{#each row as v, c (c)}
						<td
							class="group max-w-[360px] px-3 py-1.5 font-mono text-xs {numeric[c] ? 'text-right tabular-nums' : ''} {v === null
								? 'italic text-muted-foreground/70'
								: ''}"
							title={v !== null && v.length > 120 ? v : undefined}
						>
							<div class="flex items-center gap-1 {numeric[c] ? 'justify-end' : ''}">
								<span class="truncate whitespace-pre">{display(v)}</span>
								<button
									class="invisible shrink-0 rounded p-0.5 text-muted-foreground hover:text-foreground group-hover:visible"
									onclick={() => copyCell(v)}
									aria-label="Copy value"
								>
									<Copy class="h-3 w-3" />
								</button>
							</div>
						</td>
					{/each}
				</tr>
			{:else}
				<tr>
					<td colspan={columns.length + (hasActions ? 1 : 0)} class="px-3 py-8 text-center text-sm text-muted-foreground">{emptyText}</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>
