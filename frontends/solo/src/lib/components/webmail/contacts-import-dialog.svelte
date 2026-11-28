<script lang="ts" module>
	/**
	 * Bytes of an address-book export as text: UTF-16 with a BOM, else UTF-8
	 * (a UTF-8 BOM is dropped), else Windows-1252 (older Outlook CSVs).
	 */
	export function decodeAddressBook(bytes: Uint8Array): string {
		if (bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder('utf-16le').decode(bytes.subarray(2));
		if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder('utf-16be').decode(bytes.subarray(2));
		try {
			return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
		} catch {
			return new TextDecoder('windows-1252').decode(bytes);
		}
	}
</script>

<script lang="ts">
	import { untrack } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { ChevronDown, FileUp, Loader2, Upload } from '@lucide/svelte';
	import * as Dialog from '$lib/components/ui/dialog';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import {
		CONTACTS_IMPORT_MAX_BYTES,
		CONTACTS_IMPORT_MAX_ENTRIES,
		webmailApi,
		type ImportDuplicates,
		type ImportParseResponse
	} from '$lib/api/webmail';
	import { cn } from '$lib/utils';

	let {
		open = $bindable(false),
		onimported
	}: {
		open?: boolean;
		/** After a successful import (refresh the list). */
		onimported: () => void;
	} = $props();

	const ACCEPT = '.vcf,.vcard,.csv,text/vcard,text/x-vcard,text/csv';
	const DUPLICATES: { value: ImportDuplicates; label: string; hint: string }[] = [
		{ value: 'skip', label: 'Skip (keep mine)', hint: 'Contacts you already have stay as they are.' },
		{ value: 'merge', label: 'Merge', hint: 'Fill in a missing name and add the imported notes.' },
		{ value: 'overwrite', label: 'Replace with imported', hint: 'The imported name and notes replace yours.' }
	];

	let fileName = $state('');
	let reading = $state(false);
	let error = $state('');
	let preview = $state<ImportParseResponse | null>(null);
	let included = $state<boolean[]>([]);
	let duplicates = $state<ImportDuplicates>('skip');
	let importing = $state(false);
	let dragging = $state(false);
	let skippedOpen = $state(false);
	let fileInput = $state<HTMLInputElement | null>(null);

	let selectedCount = $derived(included.filter(Boolean).length);
	let existingCount = $derived(preview ? preview.entries.filter((e, i) => e.existing && included[i]).length : 0);
	let allChecked = $derived(included.length > 0 && selectedCount === included.length);

	$effect(() => {
		if (open) untrack(reset);
	});

	function reset() {
		fileName = '';
		error = '';
		preview = null;
		included = [];
		duplicates = 'skip';
		reading = importing = dragging = skippedOpen = false;
		if (fileInput) fileInput.value = '';
	}

	async function readFile(file: File) {
		error = '';
		preview = null;
		included = [];
		fileName = file.name;
		if (file.size > CONTACTS_IMPORT_MAX_BYTES) {
			error = `${file.name} is larger than 2 MB. Export fewer contacts at a time, or split the file.`;
			return;
		}
		if (file.size === 0) {
			error = `${file.name} is empty.`;
			return;
		}
		reading = true;
		try {
			const text = decodeAddressBook(new Uint8Array(await file.arrayBuffer()));
			if (new TextEncoder().encode(text).length > CONTACTS_IMPORT_MAX_BYTES) {
				error = `${file.name} is larger than 2 MB of text. Split the file and import the parts.`;
				return;
			}
			const res = await webmailApi.parseContactsImport(text, file.name);
			preview = { ...res, entries: res.entries ?? [], skipped: res.skipped ?? [] };
			included = preview.entries.map(() => true);
			if (preview.entries.length === 0) error = 'No contacts with an email address were found in this file.';
		} catch (err) {
			error = err instanceof Error ? err.message : 'Could not read the file';
		} finally {
			reading = false;
		}
	}

	function onPick(e: Event & { currentTarget: HTMLInputElement }) {
		const f = e.currentTarget.files?.[0];
		if (f) void readFile(f);
	}

	function onDrop(e: DragEvent) {
		e.preventDefault();
		dragging = false;
		const f = e.dataTransfer?.files?.[0];
		if (f) void readFile(f);
	}

	function onDragOver(e: DragEvent) {
		if (!e.dataTransfer?.types.includes('Files')) return;
		e.preventDefault();
		e.dataTransfer.dropEffect = 'copy';
		dragging = true;
	}

	function setAll(on: boolean) {
		included = included.map(() => on);
	}

	async function runImport() {
		if (!preview) return;
		const contacts = preview.entries
			.filter((_, i) => included[i])
			.map((e) => (e.notes ? { name: e.name, email: e.email, notes: e.notes } : { name: e.name, email: e.email }));
		if (contacts.length === 0) return;
		if (contacts.length > CONTACTS_IMPORT_MAX_ENTRIES) {
			error = `At most ${CONTACTS_IMPORT_MAX_ENTRIES} contacts can be imported at once. Untick some, or split the file.`;
			return;
		}
		importing = true;
		error = '';
		try {
			const r = await webmailApi.importContacts(contacts, duplicates);
			const msg = `Imported ${r.created}, updated ${r.updated}, skipped ${r.skipped}`;
			if (r.errors?.length) {
				const first = r.errors.slice(0, 3).map((x) => `${x.email}: ${x.error}`).join('; ');
				toast.warning(`${msg}. ${r.errors.length} could not be imported`, { description: first + (r.errors.length > 3 ? '; …' : '') });
			} else {
				toast.success(msg);
			}
			open = false;
			onimported();
		} catch (err) {
			error = err instanceof Error ? err.message : 'Could not import the contacts';
		} finally {
			importing = false;
		}
	}
</script>

<Dialog.Root bind:open>
	<Dialog.Content
		class="flex h-dvh max-h-dvh w-screen max-w-none flex-col gap-0 rounded-none border-0 p-0 sm:h-auto sm:max-h-[90vh] sm:max-w-2xl sm:rounded-lg sm:border"
		data-testid="wm-import-dialog"
	>
		<Dialog.Header class="border-b px-4 py-3 text-left sm:px-6 sm:py-4">
			<Dialog.Title>Import contacts</Dialog.Title>
			<Dialog.Description>From a vCard (.vcf) or CSV file exported by Gmail, Outlook, Thunderbird, your phone or another webmail.</Dialog.Description>
		</Dialog.Header>

		<div class="min-h-0 flex-1 space-y-4 overflow-y-auto px-4 py-4 sm:px-6">
			<!-- svelte-ignore a11y_no_static_element_interactions -->
			<div
				class={cn(
					'flex flex-col items-center gap-2 rounded-lg border-2 border-dashed px-4 py-6 text-center transition-colors',
					dragging ? 'border-primary bg-primary/5' : 'border-muted-foreground/25',
					preview && 'py-3'
				)}
				ondragover={onDragOver}
				ondragleave={() => (dragging = false)}
				ondrop={onDrop}
			>
				{#if reading}
					<Loader2 class="h-6 w-6 animate-spin text-muted-foreground" />
					<p class="text-sm text-muted-foreground">Reading {fileName}…</p>
				{:else}
					{#if !preview}<FileUp class="h-7 w-7 text-muted-foreground" aria-hidden="true" />{/if}
					<p class="text-sm">
						{#if fileName}<span class="font-medium break-all">{fileName}</span> ·{/if}
						<span class="text-muted-foreground">Drop a file here, or</span>
					</p>
					<Button type="button" variant="outline" size="sm" onclick={() => fileInput?.click()}>
						<Upload class="h-4 w-4" />
						{fileName ? 'Choose another file' : 'Choose a file'}
					</Button>
					<p class="text-xs text-muted-foreground">.vcf or .csv, up to 2 MB</p>
				{/if}
				<input
					bind:this={fileInput}
					type="file"
					accept={ACCEPT}
					class="sr-only"
					tabindex="-1"
					aria-label="Contacts file"
					onchange={onPick}
					data-testid="wm-import-file"
				/>
			</div>

			{#if error}
				<p class="rounded-lg border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm text-destructive" role="alert">{error}</p>
			{/if}

			{#if preview && preview.entries.length > 0}
				<div class="space-y-2">
					<div class="flex flex-wrap items-center justify-between gap-2 text-sm">
						<p>
							<span class="font-medium">{preview.entries.length}</span>
							contact{preview.entries.length === 1 ? '' : 's'} found
							<span class="text-muted-foreground">({preview.format === 'vcard' ? 'vCard' : 'CSV'})</span>
						</p>
						<label class="flex cursor-pointer items-center gap-2 text-sm">
							<input
								type="checkbox"
								class="h-4 w-4 accent-[var(--primary)]"
								checked={allChecked}
								indeterminate={selectedCount > 0 && !allChecked}
								onchange={(e) => setAll(e.currentTarget.checked)}
							/>
							Select all
						</label>
					</div>
					<ul class="max-h-80 divide-y overflow-y-auto rounded-lg border" data-testid="wm-import-preview" aria-label="Contacts in the file">
						{#each preview.entries as entry, i (i)}
							<li data-testid="wm-import-row" data-email={entry.email}>
								<label class={cn('flex cursor-pointer items-start gap-3 px-3 py-2', !included[i] && 'opacity-60')}>
									<input type="checkbox" class="mt-1 h-4 w-4 shrink-0 accent-[var(--primary)]" bind:checked={included[i]} />
									<span class="grid min-w-0 flex-1 gap-0.5 sm:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)] sm:gap-x-3">
										<span class="truncate text-sm font-medium">{entry.name || entry.email}</span>
										<span class="truncate text-sm text-muted-foreground sm:text-foreground">{entry.email}</span>
										{#if entry.notes}
											<span class="truncate text-xs text-muted-foreground sm:col-span-2" title={entry.notes}>{entry.notes}</span>
										{/if}
									</span>
									{#if entry.existing}
										<Badge variant="secondary" class="shrink-0" title={entry.existing.name ? `Saved as ${entry.existing.name}` : undefined}>
											Already in contacts
										</Badge>
									{/if}
								</label>
							</li>
						{/each}
					</ul>
				</div>

				{#if preview.skipped.length > 0}
					<div class="text-sm">
						<button
							type="button"
							class="flex items-center gap-1 text-muted-foreground hover:text-foreground"
							aria-expanded={skippedOpen}
							aria-controls="wm-import-skipped"
							onclick={() => (skippedOpen = !skippedOpen)}
							data-testid="wm-import-skipped-toggle"
						>
							<ChevronDown class={cn('h-4 w-4 transition-transform', skippedOpen && 'rotate-180')} />
							{preview.skipped.length} entr{preview.skipped.length === 1 ? 'y' : 'ies'} in the file can't be imported
						</button>
						{#if skippedOpen}
							<ul id="wm-import-skipped" class="mt-2 max-h-40 space-y-1 overflow-y-auto rounded-lg border bg-muted/30 p-3 text-xs" data-testid="wm-import-skipped">
								{#each preview.skipped as sk, k (k)}
									<li><span class="font-medium">Entry {sk.entry}:</span> {sk.reason}</li>
								{/each}
							</ul>
						{/if}
					</div>
				{/if}

				<fieldset class="space-y-2">
					<legend class="text-sm font-medium">
						When a contact already exists
						{#if existingCount > 0}<span class="font-normal text-muted-foreground">({existingCount} in this import)</span>{/if}
					</legend>
					<div class="grid gap-2 sm:grid-cols-3">
						{#each DUPLICATES as d (d.value)}
							<label class="flex cursor-pointer items-start gap-2 rounded-lg border p-2.5 has-[:checked]:border-primary has-[:checked]:bg-primary/5">
								<input
									type="radio"
									name="wm-import-duplicates"
									value={d.value}
									bind:group={duplicates}
									class="mt-0.5 accent-[var(--primary)]"
									data-testid="wm-import-duplicates-{d.value}"
								/>
								<span>
									<span class="block text-sm font-medium">{d.label}</span>
									<span class="block text-xs text-muted-foreground">{d.hint}</span>
								</span>
							</label>
						{/each}
					</div>
				</fieldset>
			{/if}
		</div>

		<Dialog.Footer class="flex-row justify-end gap-2 border-t px-4 py-3 sm:px-6">
			<Button type="button" variant="outline" onclick={() => (open = false)} disabled={importing}>Cancel</Button>
			<Button
				type="button"
				disabled={!preview || selectedCount === 0 || importing || reading}
				onclick={runImport}
				data-testid="wm-import-confirm"
			>
				{#if importing}<Loader2 class="h-4 w-4 animate-spin" />{/if}
				Import {selectedCount || ''} contact{selectedCount === 1 ? '' : 's'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
