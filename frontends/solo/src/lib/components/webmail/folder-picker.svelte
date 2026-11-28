<script lang="ts">
	import { FolderPlus } from '@lucide/svelte';
	import { toast } from 'svelte-sonner';
	import * as Select from '$lib/components/ui/select';
	import FolderDialog from './folder-dialog.svelte';
	import type { WebmailFolder } from '$lib/api/webmail';
	import { folderLabel, folderTree } from '$lib/webmail/utils';
	import { useMailStore } from '$lib/webmail/mail-store.svelte';
	import { cn } from '$lib/utils';

	/**
	 * Choose a mail folder (shown as the folder tree), or create one in place
	 * with "New folder…", which then becomes the choice.
	 */
	let {
		value = $bindable(''),
		id,
		label = 'Folder',
		invalid = false,
		class: className,
		testid
	}: {
		value?: string;
		id?: string;
		/** Accessible name of the trigger. */
		label?: string;
		invalid?: boolean;
		class?: string;
		testid?: string;
	} = $props();

	const NEW = '__amira_new_folder__';
	const store = useMailStore();

	let tree = $derived(folderTree(store.folders));
	let selected = $derived(store.folder(value));
	let createOpen = $state(false);

	$effect(() => {
		if (!store.foldersLoaded) void store.loadFolders();
	});

	function display(): string {
		if (!value) return 'Choose a folder';
		if (selected) return folderLabel(selected);
		return `${value} (not found)`;
	}

	async function created(f: WebmailFolder | null) {
		await store.loadFolders();
		if (f?.path) {
			value = f.path;
			toast.success(`Folder "${f.name}" created`);
		}
	}
</script>

<Select.Root
	type="single"
	bind:value={
		() => value,
		(v) => {
			if (v === NEW) createOpen = true;
			else value = v;
		}
	}
>
	<Select.Trigger
		{id}
		class={cn('w-full min-w-0', !value && 'text-muted-foreground', className)}
		aria-label={label}
		aria-invalid={invalid || undefined}
		data-testid={testid}
	>
		<span class="truncate">{display()}</span>
	</Select.Trigger>
	<Select.Content class="max-h-72">
		{#each tree as f (f.path)}
			<Select.Item value={f.path} label={folderLabel(f)}>
				<span class="truncate" style="padding-left: {f.depth * 12}px">{folderLabel(f)}</span>
			</Select.Item>
		{:else}
			<Select.Item value="" label="No folders" disabled>No folders</Select.Item>
		{/each}
		<Select.Separator />
		<Select.Item value={NEW} label="New folder…" data-testid="wm-folder-picker-new">
			<FolderPlus class="h-4 w-4" /> New folder…
		</Select.Item>
	</Select.Content>
</Select.Root>

<FolderDialog bind:open={createOpen} mode="create" folders={store.folders} ondone={(f) => created(f)} />
