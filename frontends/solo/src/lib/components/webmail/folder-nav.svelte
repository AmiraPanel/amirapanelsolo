<script lang="ts">
	import type { Component } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		Archive,
		File,
		Folder,
		FolderPlus,
		Inbox,
		MoreHorizontal,
		OctagonAlert,
		Pencil,
		Send,
		SquarePen,
		Trash2,
		FolderInput,
		CheckCheck,
		Eraser
	} from '@lucide/svelte';
	import * as DropdownMenu from '$lib/components/ui/dropdown-menu';
	import * as ContextMenu from '$lib/components/ui/context-menu';
	import { Button } from '$lib/components/ui/button';
	import { Progress } from '$lib/components/ui/progress';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import FolderDialog from './folder-dialog.svelte';
	import { webmailApi, type SpecialUse, type WebmailFolder } from '$lib/api/webmail';
	import { DRAG_TYPE, MENU_PLACEMENT, folderLabel, folderTree, type FolderNode, type MsgRef } from '$lib/webmail/utils';
	import { useMailStore } from '$lib/webmail/mail-store.svelte';
	import { formatBytes } from '$lib/utils/format';
	import { cn } from '$lib/utils';

	let {
		current,
		onselect,
		ondropmessages,
		onfolderchanged,
		onemptied
	}: {
		current: string;
		onselect: (path: string) => void;
		/** Messages dropped on a folder (they may come from several folders). */
		ondropmessages: (to: string, items: MsgRef[]) => void;
		/** A folder was renamed (new path) or deleted (null). */
		onfolderchanged?: (oldPath: string, newPath: string | null) => void;
		/** Trash / Junk was emptied. */
		onemptied?: (path: string) => void;
	} = $props();

	const store = useMailStore();

	const ICONS: Record<SpecialUse, Component<{ class?: string }>> = {
		inbox: Inbox,
		sent: Send,
		drafts: File,
		trash: Trash2,
		junk: OctagonAlert,
		archive: Archive
	};

	let tree = $derived(folderTree(store.folders));
	let dropTarget = $state<string | null>(null);

	let dialogOpen = $state(false);
	let dialogMode = $state<'create' | 'rename'>('create');
	let dialogFolder = $state<WebmailFolder | null>(null);
	let dialogParent = $state<string | null>(null);
	let deleteTarget = $state<WebmailFolder | null>(null);
	let deleteOpen = $state(false);

	let emptyTarget = $state<WebmailFolder | null>(null);
	let emptyOpen = $state(false);
	/** Message count shown in the confirm (captured when it opens). */
	let emptyCount = $state(0);

	let quota = $derived(store.me?.quota ?? null);

	function hasChildren(f: WebmailFolder): boolean {
		const d = f.delimiter || '/';
		return store.folders.some((x) => x.path !== f.path && (x.parent === f.path || x.path.startsWith(f.path + d)));
	}

	function isEmptiable(f: WebmailFolder): boolean {
		return f.special_use === 'trash' || f.special_use === 'junk';
	}

	function askEmpty(f: WebmailFolder) {
		emptyTarget = f;
		emptyCount = f.total;
		emptyOpen = true;
	}

	async function confirmEmpty() {
		const f = emptyTarget;
		if (!f) return;
		try {
			await webmailApi.emptyFolder(f.path);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : `Could not empty ${folderLabel(f)}`);
			throw err;
		}
		toast.success(`${folderLabel(f)} emptied`);
		store.setUnread(f.path, 0);
		const local = store.folders.find((x) => x.path === f.path);
		if (local) local.total = 0;
		store.notifyChanged(f.path);
		onemptied?.(f.path);
		void store.loadFolders();
	}

	async function markAllRead(f: WebmailFolder) {
		try {
			await webmailApi.markFolderRead(f.path);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not mark the folder as read');
			return;
		}
		store.setUnread(f.path, 0);
		store.notifyChanged(f.path);
		toast.success(`All messages in ${folderLabel(f)} marked as read`);
		void store.loadFolders();
	}

	function askDelete(f: WebmailFolder) {
		deleteTarget = f;
		deleteOpen = true;
	}

	/** Item / Separator of either menu kind, so both menus share one item list. */
	type MenuKit = { Item: Component<any>; Separator: Component<any> };
	const CTX: MenuKit = { Item: ContextMenu.Item, Separator: ContextMenu.Separator };
	const DROP: MenuKit = { Item: DropdownMenu.Item, Separator: DropdownMenu.Separator };
	let quotaPct = $derived(quota && quota.limit_bytes ? Math.min(100, (quota.used_bytes / quota.limit_bytes) * 100) : 0);

	function openCreate(parent: string | null = null) {
		dialogMode = 'create';
		dialogFolder = null;
		dialogParent = parent;
		dialogOpen = true;
	}

	function openRename(f: WebmailFolder) {
		dialogMode = 'rename';
		dialogFolder = f;
		dialogParent = null;
		dialogOpen = true;
	}

	async function afterSave(f: WebmailFolder | null, oldPath: string | null) {
		await store.loadFolders();
		if (oldPath) {
			toast.success('Folder renamed');
			const renamed = f?.path ?? null;
			if (renamed) onfolderchanged?.(oldPath, renamed);
		} else {
			toast.success(`Folder "${f?.name ?? 'new folder'}" created`);
		}
	}

	async function confirmDelete() {
		const f = deleteTarget;
		if (!f) return;
		try {
			await webmailApi.deleteFolder(f.path);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not delete the folder');
			throw err;
		}
		toast.success(`Folder "${f.name}" deleted`);
		await store.loadFolders();
		onfolderchanged?.(f.path, null);
	}

	function hasMailDrag(e: DragEvent): boolean {
		return !!e.dataTransfer?.types.includes(DRAG_TYPE);
	}

	function onDragOver(e: DragEvent, f: WebmailFolder) {
		if (!hasMailDrag(e) || f.path === current) return;
		e.preventDefault();
		e.dataTransfer!.dropEffect = 'move';
		dropTarget = f.path;
	}

	function onDrop(e: DragEvent, f: WebmailFolder) {
		dropTarget = null;
		if (!hasMailDrag(e)) return;
		e.preventDefault();
		try {
			const data = JSON.parse(e.dataTransfer!.getData(DRAG_TYPE)) as { items?: MsgRef[] };
			const items = (Array.isArray(data.items) ? data.items : []).filter(
				(x) => x && typeof x.folder === 'string' && Number.isInteger(x.uid) && x.folder !== f.path
			);
			if (items.length === 0) return;
			ondropmessages(f.path, items);
		} catch {
			// not ours
		}
	}
</script>

<div class="flex h-full min-h-0 flex-col">
	<div class="p-3">
		<Button class="w-full justify-start gap-2 shadow-sm" onclick={() => store.openCompose({ mode: 'new' })} data-testid="wm-compose-button" aria-keyshortcuts="c">
			<SquarePen class="h-4 w-4" />
			Compose
		</Button>
	</div>

	<nav class="min-h-0 flex-1 overflow-y-auto px-2 pb-2" aria-label="Folders">
		{#if !store.foldersLoaded}
			<div class="space-y-2 px-2 py-1" aria-busy="true">
				{#each Array(6) as _, i (i)}
					<Skeleton class="h-7 w-full" />
				{/each}
			</div>
		{:else if store.foldersError && store.folders.length === 0}
			<div class="px-2 py-4 text-sm text-muted-foreground">
				<p>{store.foldersError}</p>
				<Button variant="link" class="h-auto px-0" onclick={() => store.loadFolders()}>Try again</Button>
			</div>
		{:else}
			<ul class="space-y-0.5" data-testid="wm-folders">
				{#each tree as f (f.path)}
					{@const Icon = f.special_use ? ICONS[f.special_use] : Folder}
					{@const active = f.path === current}
					<ContextMenu.Root>
					<ContextMenu.Trigger>
						{#snippet child({ props })}
					<li
						{...props}
						class="group relative outline-none"
						ondragover={(e) => onDragOver(e, f)}
						ondragleave={() => {
							if (dropTarget === f.path) dropTarget = null;
						}}
						ondrop={(e) => onDrop(e, f)}
						data-testid="wm-folder-item"
					>
						<button
							type="button"
							class={cn(
								'flex w-full items-center gap-2.5 rounded-md py-1.5 pr-8 text-left text-sm transition-colors',
								active ? 'bg-primary/10 font-medium text-primary' : 'text-foreground/80 hover:bg-accent hover:text-foreground',
								dropTarget === f.path && 'bg-primary/15 ring-2 ring-primary/50'
							)}
							style="padding-left: {10 + f.depth * 14}px"
							aria-current={active ? 'page' : undefined}
							data-folder={f.path}
							data-special={f.special_use ?? undefined}
							onclick={() => onselect(f.path)}
						>
							<Icon class={cn('h-4 w-4 shrink-0', active ? 'text-primary' : 'text-muted-foreground')} />
							<span class="min-w-0 flex-1 truncate">{folderLabel(f)}</span>
							{#if f.unread > 0 && f.special_use !== 'trash' && f.special_use !== 'sent' && f.special_use !== 'drafts'}
								<span
									class={cn(
										'ml-auto shrink-0 text-xs tabular-nums',
										active ? 'text-primary' : 'font-semibold text-foreground',
										isEmptiable(f) && f.total > 0 && 'group-hover:invisible'
									)}
									data-testid="wm-unread-count"
									aria-label="{f.unread} unread"
								>
									{f.unread > 9999 ? '9999+' : f.unread}
								</span>
							{:else if f.special_use === 'drafts' && f.total > 0}
								<span class="ml-auto shrink-0 text-xs tabular-nums text-muted-foreground" aria-label="{f.total} drafts">{f.total}</span>
							{/if}
						</button>
						<div
							class={cn(
								'absolute right-1 top-1/2 flex -translate-y-1/2 items-center gap-0.5 opacity-0 transition-opacity group-hover:opacity-100 focus-within:opacity-100',
								active && 'opacity-100 md:opacity-0'
							)}
						>
							{#if isEmptiable(f) && f.total > 0}
								<button
									type="button"
									class="rounded px-1.5 py-0.5 text-xs font-medium text-muted-foreground hover:bg-destructive/10 hover:text-destructive"
									onclick={() => askEmpty(f)}
									aria-label="Empty {folderLabel(f)}"
									data-testid="wm-empty-folder"
								>
									Empty
								</button>
							{/if}
							<DropdownMenu.Root>
								<DropdownMenu.Trigger>
									{#snippet child({ props })}
										<button {...props} type="button" class="flex h-6 w-6 items-center justify-center rounded hover:bg-foreground/10" aria-label="Folder actions for {folderLabel(f)}">
											<MoreHorizontal class="h-3.5 w-3.5" />
										</button>
									{/snippet}
								</DropdownMenu.Trigger>
								<DropdownMenu.Content align="start" class="w-52">
									{@render folderMenu(DROP, f)}
								</DropdownMenu.Content>
							</DropdownMenu.Root>
						</div>
					</li>
						{/snippet}
					</ContextMenu.Trigger>
					<ContextMenu.Content class="w-52 max-w-[calc(100vw-1rem)]" {...MENU_PLACEMENT} data-testid="wm-folder-menu">
						{@render folderMenu(CTX, f)}
					</ContextMenu.Content>
					</ContextMenu.Root>
				{/each}
			</ul>
			<button
				type="button"
				class="mt-2 flex w-full items-center gap-2.5 rounded-md px-2.5 py-1.5 text-sm text-muted-foreground hover:bg-accent hover:text-foreground"
				onclick={() => openCreate(null)}
				data-testid="wm-new-folder"
			>
				<FolderPlus class="h-4 w-4" />
				New folder
			</button>
		{/if}
	</nav>

	{#if quota}
		<div class="border-t px-4 py-3 text-xs text-muted-foreground" data-testid="wm-quota">
			{#if quota.limit_bytes}
				<Progress value={quotaPct} max={100} class={cn('mb-1.5 h-1.5', quotaPct > 90 && '[&>[data-slot=progress-indicator]]:bg-destructive')} aria-label="Mailbox storage used" />
				<p>{formatBytes(quota.used_bytes)} of {formatBytes(quota.limit_bytes)} used</p>
			{:else}
				<p>{formatBytes(quota.used_bytes)} used</p>
			{/if}
		</div>
	{/if}
</div>

{#snippet folderMenu(M: MenuKit, f: FolderNode)}
	<M.Item disabled={f.unread === 0} onSelect={() => markAllRead(f)} data-testid="wm-folder-mark-read">
		<CheckCheck class="h-4 w-4" /> Mark all as read
	</M.Item>
	{#if isEmptiable(f)}
		<M.Item variant="destructive" disabled={f.total === 0} onSelect={() => askEmpty(f)} data-testid="wm-folder-empty">
			<Eraser class="h-4 w-4" /> Empty {folderLabel(f)}
		</M.Item>
	{/if}
	<M.Separator />
	<M.Item onSelect={() => openCreate(f.path)} data-testid="wm-folder-new-sub">
		<FolderInput class="h-4 w-4" /> New sub-folder
	</M.Item>
	<M.Item disabled={!!f.special_use} onSelect={() => openRename(f)} data-testid="wm-folder-rename">
		<Pencil class="h-4 w-4" /> Rename
	</M.Item>
	{@const parentBlocked = !f.special_use && hasChildren(f)}
	<M.Item
		variant="destructive"
		disabled={!!f.special_use || parentBlocked}
		onSelect={() => askDelete(f)}
		title={parentBlocked ? 'Delete or move its sub-folders first' : undefined}
		data-testid="wm-folder-delete"
	>
		<Trash2 class="h-4 w-4" />
		<span class="flex flex-col">
			Delete
			{#if parentBlocked}<span class="text-[11px] text-muted-foreground">Has sub-folders</span>{/if}
		</span>
	</M.Item>
{/snippet}

<ConfirmDialog
	bind:open={emptyOpen}
	title="Empty {emptyTarget ? folderLabel(emptyTarget) : ''}?"
	description={emptyCount > 0
		? `Permanently delete ${emptyCount} message${emptyCount === 1 ? '' : 's'}? This can't be undone.`
		: "Permanently delete every message in it? This can't be undone."}
	confirmLabel="Empty {emptyTarget ? folderLabel(emptyTarget) : ''}"
	onConfirm={confirmEmpty}
/>

<FolderDialog
	bind:open={dialogOpen}
	mode={dialogMode}
	folder={dialogFolder}
	parent={dialogParent}
	folders={store.folders}
	ondone={afterSave}
/>

<ConfirmDialog
	bind:open={deleteOpen}
	title="Delete folder?"
	description={deleteTarget ? `"${deleteTarget.name}" and the messages in it will be deleted permanently.` : ''}
	confirmLabel="Delete folder"
	onConfirm={confirmDelete}
/>
