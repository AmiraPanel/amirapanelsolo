<script lang="ts">
	import { onMount } from 'svelte';
	import { Editor } from '@tiptap/core';
	import StarterKit from '@tiptap/starter-kit';
	import { Placeholder } from '@tiptap/extensions';
	import {
		Bold,
		Italic,
		Underline,
		Strikethrough,
		List,
		ListOrdered,
		Quote,
		Link2,
		Unlink,
		RemoveFormatting,
		Undo2,
		Redo2
	} from '@lucide/svelte';
	import * as Popover from '$lib/components/ui/popover';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { cn } from '$lib/utils';

	let {
		content = '',
		placeholder = '',
		label = 'Message body',
		onchange,
		onfiles,
		onready,
		editor = $bindable(null),
		compact = false,
		class: className,
		contentClass
	}: {
		/** Initial HTML (parsed into the editor schema; anything else is dropped). */
		content?: string;
		placeholder?: string;
		label?: string;
		onchange?: (html: string, text: string) => void;
		/** Files pasted or dropped into the editor (become attachments). */
		onfiles?: (files: File[]) => void;
		onready?: (editor: Editor) => void;
		editor?: Editor | null;
		compact?: boolean;
		class?: string;
		contentClass?: string;
	} = $props();

	let host: HTMLDivElement;
	// Bumped on every transaction so toolbar state re-evaluates.
	let tx = $state(0);
	let linkOpen = $state(false);
	let linkUrl = $state('');
	let linkError = $state('');

	onMount(() => {
		const ed = new Editor({
			element: host,
			content,
			extensions: [
				StarterKit.configure({
					heading: { levels: [2, 3] },
					codeBlock: false,
					link: {
						openOnClick: false,
						autolink: true,
						linkOnPaste: true,
						defaultProtocol: 'https',
						protocols: ['mailto'],
						HTMLAttributes: { rel: 'noopener noreferrer', target: '_blank' },
						isAllowedUri: (url) => /^(https?:|mailto:)/i.test(url)
					}
				}),
				Placeholder.configure({ placeholder })
			],
			editorProps: {
				attributes: {
					class: cn('wm-prose min-h-full px-4 py-3 text-sm outline-none', contentClass),
					role: 'textbox',
					'aria-multiline': 'true',
					'aria-label': label,
					spellcheck: 'true'
				},
				handlePaste: (_view, event) => {
					const files = Array.from(event.clipboardData?.files ?? []);
					if (files.length && onfiles) {
						event.preventDefault();
						onfiles(files);
						return true;
					}
					return false;
				},
				handleDrop: (_view, event) => {
					const files = Array.from((event as DragEvent).dataTransfer?.files ?? []);
					if (files.length && onfiles) {
						event.preventDefault();
						onfiles(files);
						return true;
					}
					return false;
				}
			},
			onTransaction: () => {
				tx++;
			},
			onUpdate: ({ editor: e }) => {
				onchange?.(e.getHTML(), e.getText({ blockSeparator: '\n\n' }));
			}
		});
		editor = ed;
		onready?.(ed);
		return () => {
			ed.destroy();
			editor = null;
		};
	});

	function isActive(name: string): boolean {
		void tx;
		return editor?.isActive(name) ?? false;
	}

	function can(cmd: 'undo' | 'redo'): boolean {
		void tx;
		if (!editor) return false;
		return cmd === 'undo' ? editor.can().undo() : editor.can().redo();
	}

	function openLink(open: boolean) {
		linkOpen = open;
		if (open) {
			linkUrl = editor?.getAttributes('link').href ?? '';
			linkError = '';
		}
	}

	function applyLink(e: SubmitEvent) {
		e.preventDefault();
		if (!editor) return;
		let url = linkUrl.trim();
		if (!url) {
			editor.chain().focus().extendMarkRange('link').unsetLink().run();
			linkOpen = false;
			return;
		}
		if (!/^[a-z][a-z0-9+.-]*:/i.test(url)) url = url.includes('@') && !url.includes('/') ? `mailto:${url}` : `https://${url}`;
		if (!/^(https?:|mailto:)/i.test(url)) {
			linkError = 'Only web (https) and mailto links are allowed.';
			return;
		}
		const chain = editor.chain().focus().extendMarkRange('link');
		if (editor.state.selection.empty && !editor.isActive('link')) {
			chain.insertContent({ type: 'text', text: url, marks: [{ type: 'link', attrs: { href: url } }] }).run();
		} else {
			chain.setLink({ href: url }).run();
		}
		linkOpen = false;
	}

	type Tool = { label: string; icon: typeof Bold; active?: () => boolean; run: () => void; shortcut?: string; disabled?: () => boolean };

	const tools: (Tool | 'sep')[] = [
		{ label: 'Bold', icon: Bold, shortcut: 'Ctrl+B', active: () => isActive('bold'), run: () => editor?.chain().focus().toggleBold().run() },
		{ label: 'Italic', icon: Italic, shortcut: 'Ctrl+I', active: () => isActive('italic'), run: () => editor?.chain().focus().toggleItalic().run() },
		{ label: 'Underline', icon: Underline, shortcut: 'Ctrl+U', active: () => isActive('underline'), run: () => editor?.chain().focus().toggleUnderline().run() },
		{ label: 'Strikethrough', icon: Strikethrough, active: () => isActive('strike'), run: () => editor?.chain().focus().toggleStrike().run() },
		'sep',
		{ label: 'Bulleted list', icon: List, active: () => isActive('bulletList'), run: () => editor?.chain().focus().toggleBulletList().run() },
		{ label: 'Numbered list', icon: ListOrdered, active: () => isActive('orderedList'), run: () => editor?.chain().focus().toggleOrderedList().run() },
		{ label: 'Quote', icon: Quote, active: () => isActive('blockquote'), run: () => editor?.chain().focus().toggleBlockquote().run() }
	];
	const tailTools: Tool[] = [
		{ label: 'Clear formatting', icon: RemoveFormatting, run: () => editor?.chain().focus().unsetAllMarks().clearNodes().run() },
		{ label: 'Undo', icon: Undo2, shortcut: 'Ctrl+Z', disabled: () => !can('undo'), run: () => editor?.chain().focus().undo().run() },
		{ label: 'Redo', icon: Redo2, shortcut: 'Ctrl+Shift+Z', disabled: () => !can('redo'), run: () => editor?.chain().focus().redo().run() }
	];
</script>

<div class={cn('flex min-h-0 flex-col', className)}>
	<div
		class={cn('flex flex-wrap items-center gap-0.5 border-b bg-muted/30 px-2 py-1', compact && 'px-1')}
		role="toolbar"
		aria-label="Formatting"
	>
		{#each tools as t, i (i)}
			{#if t === 'sep'}
				<span class="mx-1 h-5 w-px bg-border" aria-hidden="true"></span>
			{:else}
				<button
					type="button"
					class={cn(
						'inline-flex h-7 w-7 items-center justify-center rounded text-muted-foreground transition-colors hover:bg-accent hover:text-foreground disabled:opacity-40',
						t.active?.() && 'bg-accent text-foreground'
					)}
					aria-label={t.label}
					title={t.shortcut ? `${t.label} (${t.shortcut})` : t.label}
					aria-pressed={t.active ? t.active() : undefined}
					onmousedown={(e) => e.preventDefault()}
					onclick={t.run}
				>
					<t.icon class="h-3.5 w-3.5" />
				</button>
			{/if}
		{/each}
		<Popover.Root open={linkOpen} onOpenChange={openLink}>
			<Popover.Trigger>
				{#snippet child({ props })}
					<button
						{...props}
						type="button"
						class={cn(
							'inline-flex h-7 w-7 items-center justify-center rounded text-muted-foreground transition-colors hover:bg-accent hover:text-foreground',
							isActive('link') && 'bg-accent text-foreground'
						)}
						aria-label="Insert link"
						title="Insert link"
					>
						<Link2 class="h-3.5 w-3.5" />
					</button>
				{/snippet}
			</Popover.Trigger>
			<Popover.Content class="w-80 p-3" align="start">
				<form class="space-y-2" onsubmit={applyLink}>
					<label for="wm-link-url" class="text-xs font-medium">Link address</label>
					<div class="flex gap-2">
						<Input id="wm-link-url" bind:value={linkUrl} placeholder="https://example.com" class="h-8" autocomplete="off" />
						<Button type="submit" size="sm">Apply</Button>
					</div>
					{#if linkError}<p class="text-xs text-destructive">{linkError}</p>{/if}
				</form>
			</Popover.Content>
		</Popover.Root>
		{#if isActive('link')}
			<button
				type="button"
				class="inline-flex h-7 w-7 items-center justify-center rounded text-muted-foreground hover:bg-accent hover:text-foreground"
				aria-label="Remove link"
				title="Remove link"
				onmousedown={(e) => e.preventDefault()}
				onclick={() => editor?.chain().focus().extendMarkRange('link').unsetLink().run()}
			>
				<Unlink class="h-3.5 w-3.5" />
			</button>
		{/if}
		<span class="mx-1 h-5 w-px bg-border" aria-hidden="true"></span>
		{#each tailTools as t (t.label)}
			<button
				type="button"
				class="inline-flex h-7 w-7 items-center justify-center rounded text-muted-foreground transition-colors hover:bg-accent hover:text-foreground disabled:opacity-40"
				aria-label={t.label}
				title={t.shortcut ? `${t.label} (${t.shortcut})` : t.label}
				disabled={t.disabled?.()}
				onmousedown={(e) => e.preventDefault()}
				onclick={t.run}
			>
				<t.icon class="h-3.5 w-3.5" />
			</button>
		{/each}
	</div>
	<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
	<div
		class="min-h-0 flex-1 cursor-text overflow-y-auto"
		bind:this={host}
		data-testid="wm-editor"
		onclick={(e) => {
			if (e.target === e.currentTarget) editor?.commands.focus('end');
		}}
	></div>
</div>

<style>
	:global(.wm-prose) {
		line-height: 1.6;
		word-break: break-word;
	}
	:global(.wm-prose > * + *) {
		margin-top: 0.6em;
	}
	:global(.wm-prose p) {
		min-height: 1em;
	}
	:global(.wm-prose h2) {
		font-size: 1.25em;
		font-weight: 600;
	}
	:global(.wm-prose h3) {
		font-size: 1.1em;
		font-weight: 600;
	}
	:global(.wm-prose ul) {
		list-style: disc;
		padding-left: 1.5em;
	}
	:global(.wm-prose ol) {
		list-style: decimal;
		padding-left: 1.5em;
	}
	:global(.wm-prose blockquote) {
		border-left: 3px solid var(--border);
		padding-left: 0.75em;
		color: var(--muted-foreground);
	}
	:global(.wm-prose a) {
		color: var(--primary);
		text-decoration: underline;
	}
	:global(.wm-prose code) {
		font-family: var(--font-mono);
		font-size: 0.9em;
		background: var(--muted);
		padding: 0.1em 0.3em;
		border-radius: 4px;
	}
	:global(.wm-prose p.is-editor-empty:first-child::before) {
		content: attr(data-placeholder);
		color: var(--muted-foreground);
		float: left;
		height: 0;
		pointer-events: none;
	}
</style>
