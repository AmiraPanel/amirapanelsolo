<script lang="ts" module>
	/** Actions a message context menu can ask for (handled by the mail page). */
	export type MessageMenuAction =
		| 'reply'
		| 'reply_all'
		| 'forward'
		| 'edit_draft'
		| 'read'
		| 'unread'
		| 'star'
		| 'unstar'
		| 'move'
		| 'archive'
		| 'spam'
		| 'notspam'
		| 'delete';
</script>

<script lang="ts">
	import { MediaQuery } from 'svelte/reactivity';
	import {
		Archive,
		ChevronDown,
		Download,
		ExternalLink,
		FolderInput,
		Forward,
		Mail,
		MailOpen,
		OctagonAlert,
		Pencil,
		Reply,
		ReplyAll,
		ShieldCheck,
		Star,
		Trash2
	} from '@lucide/svelte';
	import * as ContextMenu from '$lib/components/ui/context-menu';
	import { rawMessageUrl, type WebmailFolder } from '$lib/api/webmail';
	import { folderLabel, folderTree, type MsgRef } from '$lib/webmail/utils';
	import { cn } from '$lib/utils';

	/**
	 * The items of a message context menu (list rows and the reading pane).
	 * `refs` are the messages it acts on: one message, or the whole
	 * selection when the right-clicked row is part of it (search results may
	 * span folders; `folder` is then undefined and the page acts per folder).
	 * Reply / forward / download / open in new tab need exactly one message.
	 */
	let {
		refs,
		anyUnread,
		allFlagged,
		folder,
		folders,
		onaction
	}: {
		refs: MsgRef[];
		anyUnread: boolean;
		allFlagged: boolean;
		folder: WebmailFolder | undefined;
		folders: WebmailFolder[];
		onaction: (action: MessageMenuAction, refs: MsgRef[], target?: string) => void;
	} = $props();

	let single = $derived(refs.length === 1 ? refs[0]! : null);
	let isDrafts = $derived(folder?.special_use === 'drafts');
	let isJunk = $derived(folder?.special_use === 'junk');
	let permanent = $derived(folder?.special_use === 'trash' || folder?.special_use === 'junk');
	let hasArchive = $derived(folders.some((f) => f.special_use === 'archive') && folder?.special_use !== 'archive');
	/**
	 * Phones and touch screens: a fly-out submenu has no room to the right
	 * (and hover submenus are awkward by touch), so "Move to" expands the
	 * folder list in place inside the (scrollable) menu instead.
	 */
	const inlineMove = new MediaQuery('(max-width: 639px), (pointer: coarse)');
	let moveOpen = $state(false);
	let moveTargets = $derived(folderTree(folders).filter((f) => !folder || f.path !== folder.path));

	function download() {
		if (single == null) return;
		const a = document.createElement('a');
		a.href = rawMessageUrl(single.folder, single.uid);
		a.download = '';
		a.rel = 'noopener';
		document.body.appendChild(a);
		a.click();
		a.remove();
	}

	function openInTab() {
		if (single == null) return;
		const q = new URLSearchParams({ folder: single.folder, uid: String(single.uid) });
		window.open(`/webmail?${q}`, '_blank', 'noopener');
	}
</script>

{#if refs.length > 1}
	<ContextMenu.Label class="text-xs font-normal text-muted-foreground">{refs.length} selected messages</ContextMenu.Label>
{/if}
{#if isDrafts}
	<ContextMenu.Item disabled={single == null} onSelect={() => onaction('edit_draft', refs)} data-testid="wm-ctx-edit-draft">
		<Pencil /> Edit draft
	</ContextMenu.Item>
{:else}
	<ContextMenu.Item disabled={single == null} onSelect={() => onaction('reply', refs)} data-testid="wm-ctx-reply">
		<Reply /> Reply <ContextMenu.Shortcut>R</ContextMenu.Shortcut>
	</ContextMenu.Item>
	<ContextMenu.Item disabled={single == null} onSelect={() => onaction('reply_all', refs)} data-testid="wm-ctx-reply-all">
		<ReplyAll /> Reply all <ContextMenu.Shortcut>A</ContextMenu.Shortcut>
	</ContextMenu.Item>
	<ContextMenu.Item disabled={single == null} onSelect={() => onaction('forward', refs)} data-testid="wm-ctx-forward">
		<Forward /> Forward <ContextMenu.Shortcut>F</ContextMenu.Shortcut>
	</ContextMenu.Item>
{/if}
<ContextMenu.Separator />
{#if anyUnread}
	<ContextMenu.Item onSelect={() => onaction('read', refs)} data-testid="wm-ctx-read"><MailOpen /> Mark as read</ContextMenu.Item>
{:else}
	<ContextMenu.Item onSelect={() => onaction('unread', refs)} data-testid="wm-ctx-unread">
		<Mail /> Mark as unread <ContextMenu.Shortcut>⇧U</ContextMenu.Shortcut>
	</ContextMenu.Item>
{/if}
<ContextMenu.Item onSelect={() => onaction(allFlagged ? 'unstar' : 'star', refs)} data-testid="wm-ctx-star">
	<Star /> {allFlagged ? 'Remove star' : 'Star'} <ContextMenu.Shortcut>S</ContextMenu.Shortcut>
</ContextMenu.Item>
<ContextMenu.Separator />
{#snippet moveItems()}
	{#each moveTargets as t (t.path)}
		<ContextMenu.Item onSelect={() => onaction('move', refs, t.path)} data-testid="wm-ctx-move-target">
			<span style="padding-left: {t.depth * 12}px" class="truncate">{folderLabel(t)}</span>
		</ContextMenu.Item>
	{:else}
		<ContextMenu.Item disabled>No other folders</ContextMenu.Item>
	{/each}
{/snippet}
{#if inlineMove.current}
	<ContextMenu.Item
		closeOnSelect={false}
		onSelect={() => (moveOpen = !moveOpen)}
		aria-expanded={moveOpen}
		data-testid="wm-ctx-move"
	>
		<FolderInput /> Move to
		<ChevronDown class={cn('ms-auto transition-transform', moveOpen && 'rotate-180')} />
	</ContextMenu.Item>
	{#if moveOpen}
		<div
			role="group"
			aria-label="Move to folder"
			class="ms-4 border-s ps-1"
			data-testid="wm-ctx-move-list"
			{@attach (el) => el.scrollIntoView({ block: 'nearest' })}
		>
			{@render moveItems()}
		</div>
	{/if}
{:else}
	<ContextMenu.Sub>
		<ContextMenu.SubTrigger data-testid="wm-ctx-move"><FolderInput /> Move to</ContextMenu.SubTrigger>
		<ContextMenu.SubContent
			collisionPadding={8}
			class="max-h-[min(20rem,var(--bits-floating-available-height))] w-56 overflow-y-auto"
		>
			{@render moveItems()}
		</ContextMenu.SubContent>
	</ContextMenu.Sub>
{/if}
{#if hasArchive}
	<ContextMenu.Item onSelect={() => onaction('archive', refs)} data-testid="wm-ctx-archive">
		<Archive /> Archive <ContextMenu.Shortcut>E</ContextMenu.Shortcut>
	</ContextMenu.Item>
{/if}
{#if isJunk}
	<ContextMenu.Item onSelect={() => onaction('notspam', refs)} data-testid="wm-ctx-notspam"><ShieldCheck /> Not spam</ContextMenu.Item>
{:else if !isDrafts}
	<ContextMenu.Item onSelect={() => onaction('spam', refs)} data-testid="wm-ctx-spam"><OctagonAlert /> Mark as spam</ContextMenu.Item>
{/if}
<ContextMenu.Item variant="destructive" onSelect={() => onaction('delete', refs)} data-testid="wm-ctx-delete">
	<Trash2 />
	{permanent ? 'Delete permanently' : 'Delete'}
	<ContextMenu.Shortcut>#</ContextMenu.Shortcut>
</ContextMenu.Item>
<ContextMenu.Separator />
<ContextMenu.Item disabled={single == null} onSelect={download} data-testid="wm-ctx-download"><Download /> Download (.eml)</ContextMenu.Item>
<ContextMenu.Item disabled={single == null} onSelect={openInTab} data-testid="wm-ctx-open-tab"><ExternalLink /> Open in new tab</ContextMenu.Item>
