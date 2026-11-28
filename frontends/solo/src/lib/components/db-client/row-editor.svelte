<script lang="ts">
	// Add / edit one row. Edit sends only changed columns; insert leaves
	// columns blank → database default (auto-increment ids, timestamps…).
	import type { Cell, ColumnDef } from '$lib/api/db-client';
	import * as Dialog from '$lib/components/ui/dialog';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Textarea } from '$lib/components/ui/textarea';
	import { Checkbox } from '$lib/components/ui/checkbox';
	import { Badge } from '$lib/components/ui/badge';
	import Loader2 from '@lucide/svelte/icons/loader-circle';

	interface Props {
		open: boolean;
		columns: ColumnDef[];
		/** Current row for edit; null to insert. */
		row: Cell[] | null;
		onSubmit: (values: Record<string, Cell>) => Promise<void>;
	}
	let { open = $bindable(), columns, row, onSubmit }: Props = $props();

	let values = $state<string[]>([]);
	let isNull = $state<boolean[]>([]);
	/** Insert: column left out (database default). */
	let useDefault = $state<boolean[]>([]);
	let saving = $state(false);
	let error = $state('');

	const LONG = /text|json|blob|xml|clob|\[\]/i;

	// Before render: the checkboxes bind to these arrays and reject undefined.
	$effect.pre(() => {
		if (!open) return;
		error = '';
		values = columns.map((_, i) => (row ? (row[i] ?? '') : ''));
		isNull = columns.map((_, i) => (row ? row[i] === null : false));
		useDefault = columns.map((c) => !row && (c.default !== null || !!c.extra || c.nullable));
	});

	async function submit() {
		const out: Record<string, Cell> = {};
		columns.forEach((c, i) => {
			if (!row) {
				if (useDefault[i]) return;
				out[c.name] = isNull[i] ? null : values[i];
				return;
			}
			const next: Cell = isNull[i] ? null : values[i];
			if (next !== row[i]) out[c.name] = next;
		});
		if (Object.keys(out).length === 0) {
			error = row ? 'Nothing changed.' : 'Enter at least one value.';
			return;
		}
		saving = true;
		error = '';
		try {
			await onSubmit(out);
			open = false;
		} catch (e) {
			error = e instanceof Error ? e.message : 'Could not save';
		} finally {
			saving = false;
		}
	}
</script>

<Dialog.Root bind:open>
	<Dialog.Content class="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
		<Dialog.Header>
			<Dialog.Title>{row ? 'Edit row' : 'Add row'}</Dialog.Title>
			<Dialog.Description>
				{row ? 'Only the fields you change are saved.' : 'Fields marked "default" are filled in by the database (ids, timestamps…).'}
			</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-3">
			{#if values.length === columns.length && useDefault.length === columns.length}
			{#each columns as col, i (col.name)}
				<div class="space-y-1">
					<div class="flex flex-wrap items-center gap-2">
						<label for="f-{i}" class="font-mono text-sm font-medium">{col.name}</label>
						<span class="text-xs text-muted-foreground">{col.type}</span>
						{#if col.primary_key}<Badge variant="outline" class="h-5 text-[10px]">primary key</Badge>{/if}
						{#if col.extra}<Badge variant="secondary" class="h-5 text-[10px]">{col.extra}</Badge>{/if}
						<div class="ml-auto flex items-center gap-3">
							{#if !row}
								<label class="flex items-center gap-1 text-xs text-muted-foreground">
									<Checkbox bind:checked={useDefault[i]} /> default
								</label>
							{/if}
							{#if col.nullable}
								<label class="flex items-center gap-1 text-xs text-muted-foreground">
									<Checkbox bind:checked={isNull[i]} disabled={!row && useDefault[i]} /> NULL
								</label>
							{/if}
						</div>
					</div>
					{#if LONG.test(col.type)}
						<Textarea
							id="f-{i}"
							bind:value={values[i]}
							rows={3}
							class="font-mono text-xs"
							disabled={isNull[i] || (!row && useDefault[i])}
							placeholder={!row && useDefault[i] ? (col.default ?? 'default') : ''}
						/>
					{:else}
						<Input
							id="f-{i}"
							bind:value={values[i]}
							class="font-mono text-xs"
							disabled={isNull[i] || (!row && useDefault[i])}
							placeholder={!row && useDefault[i] ? (col.default ?? 'default') : ''}
						/>
					{/if}
				</div>
			{/each}
			{/if}
		</div>
		{#if error}<p class="text-sm text-destructive">{error}</p>{/if}
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (open = false)} disabled={saving}>Cancel</Button>
			<Button onclick={submit} disabled={saving}>
				{#if saving}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{/if}{row ? 'Save changes' : 'Add row'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
