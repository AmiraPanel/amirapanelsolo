<script lang="ts">
	import { untrack } from 'svelte';
	import { Loader2, Plus, X } from '@lucide/svelte';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Select from '$lib/components/ui/select';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Switch } from '$lib/components/ui/switch';
	import { Textarea } from '$lib/components/ui/textarea';
	import FolderPicker from './folder-picker.svelte';
	import type { FilterActionType, FilterField, FilterLimits, FilterOp, MailFilter } from '$lib/api/webmail';
	import {
		ACTIONS,
		ACTION_LABELS,
		FIELDS,
		OP_LABELS,
		SIZE_UNITS,
		actionValueKind,
		cleanFilter,
		hasErrors,
		joinSize,
		opsFor,
		splitSize,
		validateFilter,
		type FilterErrors,
		type SizeUnit
	} from './filter-utils';

	/**
	 * Create or edit one filter. `onsave` gets the cleaned filter and throws
	 * on failure (the server's message is shown here and the dialog stays).
	 */
	let {
		open = $bindable(false),
		filter,
		limits,
		ownEmail,
		otherForwards,
		onsave
	}: {
		open?: boolean;
		/** null = a new filter. */
		filter: MailFilter | null;
		limits: FilterLimits;
		ownEmail: string;
		/** forward actions in the other enabled filters. */
		otherForwards: number;
		onsave: (f: MailFilter) => Promise<void>;
	} = $props();

	interface CondDraft {
		key: number;
		field: FilterField;
		op: FilterOp;
		value: string;
		header: string;
		sizeNum: string;
		sizeUnit: SizeUnit;
	}
	interface ActDraft {
		key: number;
		type: FilterActionType;
		value: string;
	}

	let seq = 0;
	let name = $state('');
	let enabled = $state(true);
	let match = $state<'all' | 'any'>('all');
	let conditions = $state<CondDraft[]>([]);
	let actions = $state<ActDraft[]>([]);
	let saving = $state(false);
	let serverError = $state('');
	/** Show inline errors only after the first save attempt. */
	let tried = $state(false);

	function newCond(field: FilterField = 'subject'): CondDraft {
		return { key: ++seq, field, op: opsFor(field)[0]!, value: '', header: '', sizeNum: '', sizeUnit: 'K' };
	}

	function newAct(type: FilterActionType = 'move'): ActDraft {
		return { key: ++seq, type, value: '' };
	}

	// Fresh draft each time the dialog opens.
	$effect(() => {
		if (open) untrack(reset);
	});

	function reset() {
		const f = filter;
		name = f?.name ?? '';
		enabled = f?.enabled ?? true;
		match = f?.match ?? 'all';
		conditions = f
			? f.conditions.map((c) => {
					const size = c.field === 'size' ? splitSize(c.value) : { num: '', unit: 'K' as SizeUnit };
					return { key: ++seq, field: c.field, op: c.op, value: c.field === 'size' ? '' : c.value, header: c.header ?? '', sizeNum: size.num, sizeUnit: size.unit };
				})
			: [newCond()];
		actions = f ? f.actions.map((a) => ({ key: ++seq, type: a.type, value: a.value ?? '' })) : [newAct()];
		serverError = '';
		tried = false;
		saving = false;
	}

	let draft = $derived<MailFilter>({
		id: filter?.id,
		name,
		enabled,
		match,
		conditions: conditions.map((c) =>
			c.field === 'size'
				? { field: c.field, op: c.op, value: joinSize(c.sizeNum, c.sizeUnit) }
				: c.field === 'header'
					? { field: c.field, op: c.op, value: c.value, header: c.header }
					: { field: c.field, op: c.op, value: c.value }
		),
		actions: actions.map((a) => (actionValueKind(a.type) ? { type: a.type, value: a.value } : { type: a.type }))
	});
	let errors = $derived<FilterErrors>(validateFilter(draft, limits, ownEmail, otherForwards));
	let shown = $derived<FilterErrors>(tried ? errors : { name: '', conditions: [], actions: [], general: [] });

	function setField(c: CondDraft, field: FilterField) {
		const wasSize = c.field === 'size';
		c.field = field;
		if (!opsFor(field).includes(c.op)) c.op = opsFor(field)[0]!;
		if (wasSize !== (field === 'size')) c.value = '';
	}

	function setActionType(a: ActDraft, type: FilterActionType) {
		if (actionValueKind(a.type) !== actionValueKind(type)) a.value = '';
		a.type = type;
	}

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		tried = true;
		serverError = '';
		if (hasErrors(errors)) return;
		saving = true;
		try {
			await onsave(cleanFilter($state.snapshot(draft) as MailFilter));
			open = false;
		} catch (err) {
			serverError = err instanceof Error ? err.message : 'Could not save the filter';
		} finally {
			saving = false;
		}
	}

	const OP_HINT: Partial<Record<FilterOp, string>> = {
		matches: '* stands for any text, ? for one character.',
		not_matches: '* stands for any text, ? for one character.'
	};

	function valuePlaceholder(c: CondDraft): string {
		if ((c.field === 'from' || c.field === 'to_cc') && (c.op === 'is' || c.op === 'not_is')) return 'name@example.com';
		if (c.op === 'matches' || c.op === 'not_matches') return c.field === 'subject' ? 'Invoice *' : '*@example.com';
		return c.field === 'subject' ? 'invoice' : c.field === 'header' ? 'value' : 'text';
	}

	function conditionHint(c: CondDraft): string {
		if (c.field === 'size') return '';
		if ((c.field === 'from' || c.field === 'to_cc') && (c.op === 'is' || c.op === 'not_is')) return 'Compares the address only, e.g. boss@example.com.';
		return OP_HINT[c.op] ?? '';
	}
</script>

<Dialog.Root bind:open>
	<Dialog.Content
		class="flex h-dvh max-h-dvh w-screen max-w-none flex-col gap-0 rounded-none border-0 p-0 sm:h-auto sm:max-h-[90vh] sm:max-w-2xl sm:rounded-lg sm:border"
		data-testid="wm-filter-dialog"
	>
		<Dialog.Header class="border-b px-4 py-3 text-left sm:px-6 sm:py-4">
			<Dialog.Title>{filter ? 'Edit filter' : 'New filter'}</Dialog.Title>
			<Dialog.Description>Filters run on the mail server as messages arrive, in the order of the list.</Dialog.Description>
		</Dialog.Header>

		<form class="flex min-h-0 flex-1 flex-col" onsubmit={submit} novalidate>
			<div class="min-h-0 flex-1 space-y-6 overflow-y-auto px-4 py-4 sm:px-6">
				<div class="flex flex-wrap items-end gap-4">
					<div class="min-w-0 flex-1 basis-56 space-y-2">
						<Label for="wm-filter-name">Filter name</Label>
						<Input
							id="wm-filter-name"
							bind:value={name}
							maxlength={100}
							placeholder="Invoices"
							autocomplete="off"
							aria-invalid={!!shown.name || undefined}
							data-testid="wm-filter-name"
						/>
						{#if shown.name}<p class="text-xs text-destructive">{shown.name}</p>{/if}
					</div>
					<div class="flex h-9 items-center gap-2">
						<Switch id="wm-filter-enabled" bind:checked={enabled} />
						<Label for="wm-filter-enabled" class="font-normal">{enabled ? 'On' : 'Off'}</Label>
					</div>
				</div>

				<!-- Conditions -->
				<fieldset class="space-y-3">
					<legend class="mb-2 flex flex-wrap items-center gap-2 text-sm font-medium">
						Apply when
						<Select.Root type="single" bind:value={match}>
							<Select.Trigger size="sm" class="h-8" aria-label="Which conditions must match" data-testid="wm-filter-match">
								{match === 'all' ? 'all' : 'any'}
							</Select.Trigger>
							<Select.Content>
								<Select.Item value="all" label="all" />
								<Select.Item value="any" label="any" />
							</Select.Content>
						</Select.Root>
						of these match
					</legend>

					{#if conditions.length === 0}
						<p class="rounded-lg border border-dashed px-3 py-3 text-sm text-muted-foreground" data-testid="wm-filter-every">
							No conditions: the actions apply to <strong class="font-medium text-foreground">every message</strong> that arrives.
						</p>
					{/if}

					{#each conditions as c, i (c.key)}
						{@const err = shown.conditions[i]}
						{@const hint = conditionHint(c)}
						<div class="rounded-lg border p-2 sm:border-0 sm:p-0" data-testid="wm-filter-condition">
							<div class="flex flex-wrap items-start gap-2 sm:flex-nowrap">
								<Select.Root type="single" bind:value={() => c.field, (v) => setField(c, v as FilterField)}>
									<Select.Trigger class="min-w-0 flex-1 sm:w-32 sm:flex-none" aria-label="Condition {i + 1}: field" data-testid="wm-filter-field">
										<span class="truncate">{FIELDS.find((f) => f.value === c.field)?.label}</span>
									</Select.Trigger>
									<Select.Content>
										{#each FIELDS as f (f.value)}<Select.Item value={f.value} label={f.label} />{/each}
									</Select.Content>
								</Select.Root>
								<Select.Root type="single" bind:value={c.op}>
									<Select.Trigger class="min-w-0 flex-1 sm:w-44 sm:flex-none" aria-label="Condition {i + 1}: comparison" data-testid="wm-filter-op">
										<span class="truncate">{OP_LABELS[c.op]}</span>
									</Select.Trigger>
									<Select.Content>
										{#each opsFor(c.field) as op (op)}<Select.Item value={op} label={OP_LABELS[op]} />{/each}
									</Select.Content>
								</Select.Root>
								<Button
									type="button"
									variant="ghost"
									size="icon"
									class="h-9 w-9 shrink-0 text-muted-foreground hover:text-destructive sm:order-last"
									onclick={() => (conditions = conditions.filter((x) => x.key !== c.key))}
									aria-label="Remove condition {i + 1}"
									title="Remove condition"
									data-testid="wm-filter-remove-condition"
								>
									<X class="h-4 w-4" />
								</Button>
								<div class="flex w-full min-w-0 gap-2 sm:w-auto sm:flex-1">
									{#if c.field === 'header'}
										<Input
											bind:value={c.header}
											class="w-2/5 min-w-0 sm:w-32"
											placeholder="List-Id"
											maxlength={76}
											autocomplete="off"
											aria-label="Condition {i + 1}: header name"
											aria-invalid={!!err || undefined}
											data-testid="wm-filter-header"
										/>
									{/if}
									{#if c.field === 'size'}
										<Input
											bind:value={c.sizeNum}
											inputmode="numeric"
											maxlength={9}
											class="min-w-0 flex-1"
											placeholder="10"
											aria-label="Condition {i + 1}: size"
											aria-invalid={!!err || undefined}
											data-testid="wm-filter-size"
										/>
										<Select.Root type="single" bind:value={c.sizeUnit}>
											<Select.Trigger class="w-24 flex-none" aria-label="Condition {i + 1}: unit" data-testid="wm-filter-size-unit">
												{SIZE_UNITS.find((u) => u.value === c.sizeUnit)?.label}
											</Select.Trigger>
											<Select.Content>
												{#each SIZE_UNITS as u (u.value)}<Select.Item value={u.value} label={u.label} />{/each}
											</Select.Content>
										</Select.Root>
									{:else}
										<Input
											bind:value={c.value}
											class="min-w-0 flex-1"
											placeholder={valuePlaceholder(c)}
											maxlength={limits.max_value_chars}
											autocomplete="off"
											aria-label="Condition {i + 1}: value"
											aria-invalid={!!err || undefined}
											data-testid="wm-filter-value"
										/>
									{/if}
								</div>
							</div>
							{#if err}
								<p class="mt-1 text-xs text-destructive">{err}</p>
							{:else if hint}
								<p class="mt-1 text-xs text-muted-foreground">{hint}</p>
							{/if}
						</div>
					{/each}

					<Button
						type="button"
						variant="outline"
						size="sm"
						disabled={conditions.length >= limits.max_conditions}
						onclick={() => (conditions = [...conditions, newCond()])}
						data-testid="wm-filter-add-condition"
					>
						<Plus class="h-4 w-4" /> Add condition
					</Button>
				</fieldset>

				<!-- Actions -->
				<fieldset class="space-y-3">
					<legend class="mb-2 text-sm font-medium">Then</legend>
					{#each actions as a, i (a.key)}
						{@const err = shown.actions[i]}
						{@const kind = actionValueKind(a.type)}
						<div class="rounded-lg border p-2 sm:border-0 sm:p-0" data-testid="wm-filter-action">
							<div class="flex flex-wrap items-start gap-2 sm:flex-nowrap">
								<Select.Root type="single" bind:value={() => a.type, (v) => setActionType(a, v as FilterActionType)}>
									<Select.Trigger
										class="min-w-0 flex-1 sm:w-56 sm:flex-none"
										aria-label="Action {i + 1}"
										data-testid="wm-filter-action-type"
									>
										<span class="truncate">{ACTION_LABELS[a.type]}</span>
									</Select.Trigger>
									<Select.Content>
										{#each ACTIONS as t (t.value)}<Select.Item value={t.value} label={t.label} />{/each}
									</Select.Content>
								</Select.Root>
								<Button
									type="button"
									variant="ghost"
									size="icon"
									class="h-9 w-9 shrink-0 text-muted-foreground hover:text-destructive sm:order-last"
									disabled={actions.length <= 1}
									onclick={() => (actions = actions.filter((x) => x.key !== a.key))}
									aria-label="Remove action {i + 1}"
									title="Remove action"
									data-testid="wm-filter-remove-action"
								>
									<X class="h-4 w-4" />
								</Button>
								{#if kind}
									<div class="w-full min-w-0 sm:w-auto sm:flex-1">
										{#if kind === 'folder'}
											<FolderPicker bind:value={a.value} label="Action {i + 1}: folder" invalid={!!err} testid="wm-filter-folder" />
										{:else if kind === 'email'}
											<Input
												type="email"
												bind:value={a.value}
												placeholder="name@example.com"
												autocomplete="off"
												aria-label="Action {i + 1}: email address"
												aria-invalid={!!err || undefined}
												data-testid="wm-filter-action-email"
											/>
										{:else}
											<Textarea
												bind:value={a.value}
												rows={3}
												maxlength={limits.max_value_chars}
												placeholder="This address no longer accepts mail. (optional)"
												aria-label="Action {i + 1}: reason sent back to the sender"
												data-testid="wm-filter-action-reason"
											/>
										{/if}
									</div>
								{/if}
							</div>
							{#if err}
								<p class="mt-1 text-xs text-destructive">{err}</p>
							{:else if a.type === 'forward'}
								<p class="mt-1 text-xs text-muted-foreground">The message is not kept here unless another action keeps it (e.g. Copy to folder).</p>
							{:else if a.type === 'discard'}
								<p class="mt-1 text-xs text-muted-foreground">The message is deleted for good, without a reply to the sender.</p>
							{/if}
						</div>
					{/each}
					<Button
						type="button"
						variant="outline"
						size="sm"
						disabled={actions.length >= limits.max_actions}
						onclick={() => (actions = [...actions, newAct(actions.some((x) => x.type === 'mark_read') ? 'flag' : 'mark_read')])}
						data-testid="wm-filter-add-action"
					>
						<Plus class="h-4 w-4" /> Add action
					</Button>
				</fieldset>

				{#if shown.general.length || serverError}
					<div class="space-y-1 rounded-lg border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm text-destructive" role="alert" data-testid="wm-filter-error">
						{#each shown.general as g (g)}<p>{g}</p>{/each}
						{#if serverError}<p>{serverError}</p>{/if}
					</div>
				{/if}
			</div>

			<Dialog.Footer class="flex-row justify-end gap-2 border-t px-4 py-3 sm:px-6">
				<Button type="button" variant="outline" onclick={() => (open = false)} disabled={saving}>Cancel</Button>
				<Button type="submit" disabled={saving} data-testid="wm-filter-save">
					{#if saving}<Loader2 class="h-4 w-4 animate-spin" />{/if}
					Save filter
				</Button>
			</Dialog.Footer>
		</form>
	</Dialog.Content>
</Dialog.Root>
