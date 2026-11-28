<script lang="ts">
	import { Loader2 } from '@lucide/svelte';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Select from '$lib/components/ui/select';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { webmailApi, type WebmailFolder } from '$lib/api/webmail';
	import { folderLabel, folderTree } from '$lib/webmail/utils';

	let {
		open = $bindable(false),
		mode,
		folder = null,
		parent = null,
		folders,
		ondone
	}: {
		open?: boolean;
		mode: 'create' | 'rename';
		/** The folder being renamed. */
		folder?: WebmailFolder | null;
		/** Preselected parent for "New subfolder". */
		parent?: string | null;
		folders: WebmailFolder[];
		ondone: (f: WebmailFolder | null, oldPath: string | null) => void;
	} = $props();

	let name = $state('');
	let parentPath = $state('');
	let error = $state('');
	let saving = $state(false);

	$effect(() => {
		if (open) {
			name = mode === 'rename' ? (folder?.name ?? '') : '';
			parentPath = parent ?? '';
			error = '';
		}
	});

	let tree = $derived(folderTree(folders));
	let delimiter = $derived(folders.find((f) => f.delimiter)?.delimiter ?? '/');

	function validate(n: string): string {
		if (!n) return 'Enter a folder name.';
		if (n.length > 100) return 'The name is too long.';
		if (/[\u0000-\u001f\u007f]/.test(n)) return 'The name contains invalid characters.';
		if (delimiter && n.includes(delimiter)) return `The name cannot contain "${delimiter}".`;
		if (n === '.' || n === '..') return 'Choose another name.';
		return '';
	}

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		const n = name.trim();
		error = validate(n);
		if (error) return;
		saving = true;
		try {
			if (mode === 'rename' && folder) {
				const f = await webmailApi.renameFolder(folder.path, n);
				ondone(f ?? null, folder.path);
			} else {
				const f = await webmailApi.createFolder(n, parentPath || null);
				ondone(f ?? null, null);
			}
			open = false;
		} catch (err) {
			error = err instanceof Error ? err.message : 'Could not save the folder';
		} finally {
			saving = false;
		}
	}
</script>

<Dialog.Root bind:open>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>{mode === 'rename' ? 'Rename folder' : 'New folder'}</Dialog.Title>
			<Dialog.Description>
				{mode === 'rename' ? `Give "${folder?.name ?? ''}" a new name.` : 'Folders help you keep mail organised.'}
			</Dialog.Description>
		</Dialog.Header>
		<form class="space-y-4" onsubmit={submit}>
			<div class="space-y-2">
				<Label for="wm-folder-name">Name</Label>
				<Input id="wm-folder-name" bind:value={name} autocomplete="off" aria-invalid={!!error} aria-describedby="wm-folder-error" />
			</div>
			{#if mode === 'create'}
				<div class="space-y-2">
					<Label for="wm-folder-parent">Inside</Label>
					<Select.Root type="single" bind:value={parentPath}>
						<Select.Trigger id="wm-folder-parent" class="w-full">
							{parentPath ? folderLabel(folders.find((f) => f.path === parentPath) ?? { name: parentPath, special_use: null }) : 'Top level'}
						</Select.Trigger>
						<Select.Content>
							<Select.Item value="" label="Top level">Top level</Select.Item>
							{#each tree as f (f.path)}
								<Select.Item value={f.path} label={folderLabel(f)}>
									<span style="padding-left: {f.depth * 12}px">{folderLabel(f)}</span>
								</Select.Item>
							{/each}
						</Select.Content>
					</Select.Root>
				</div>
			{/if}
			<p id="wm-folder-error" class="min-h-4 text-sm text-destructive" aria-live="polite">{error}</p>
			<Dialog.Footer>
				<Button type="button" variant="outline" onclick={() => (open = false)} disabled={saving}>Cancel</Button>
				<Button type="submit" disabled={saving}>
					{#if saving}<Loader2 class="h-4 w-4 animate-spin" />{/if}
					{mode === 'rename' ? 'Rename' : 'Create'}
				</Button>
			</Dialog.Footer>
		</form>
	</Dialog.Content>
</Dialog.Root>
