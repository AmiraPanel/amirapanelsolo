<script lang="ts" module>
	export type ViewAction =
		| 'reply'
		| 'reply_all'
		| 'forward'
		| 'archive'
		| 'delete'
		| 'spam'
		| 'notspam'
		| 'star'
		| 'unstar'
		| 'read'
		| 'unread'
		| 'move'
		| 'edit_draft';
</script>

<script lang="ts">
	import { toast } from 'svelte-sonner';
	import { mode } from 'mode-watcher';
	import {
		Archive,
		ArrowLeft,
		ChevronDown,
		ChevronUp,
		Download,
		FileArchive,
		FileImage,
		FileText,
		File as FileIcon,
		Forward,
		ImageOff,
		Mail,
		MailX,
		MoreVertical,
		OctagonAlert,
		Pencil,
		Printer,
		Reply,
		ReplyAll,
		ShieldCheck,
		Star,
		Trash2,
		FolderInput,
		Inbox as InboxIcon,
		Info,
		RefreshCw
	} from '@lucide/svelte';
	import * as DropdownMenu from '$lib/components/ui/dropdown-menu';
	import * as Tooltip from '$lib/components/ui/tooltip';
	import * as ContextMenu from '$lib/components/ui/context-menu';
	import MessageContextItems from './message-context-items.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import MailAvatar from './mail-avatar.svelte';
	import IconAction from './icon-action.svelte';
	import MessageFrame from './message-frame.svelte';
	import PlainTextBody from './plain-text-body.svelte';
	import {
		attachmentUrl,
		IMAGE_PROXY_PATH,
		normalizeImagePolicy,
		rawMessageUrl,
		webmailApi,
		type FullMessage,
		type MessageAttachment,
		type WebmailFolder
	} from '$lib/api/webmail';
	import {
		MENU_PLACEMENT,
		displayName,
		folderLabel,
		folderTree,
		formatAddress,
		formatAddressList,
		fullDate,
		htmlToText,
		relativeDate,
		sameAddress,
		unsubscribeTarget
	} from '$lib/webmail/utils';
	import { useMailStore } from '$lib/webmail/mail-store.svelte';
	import { formatBytes } from '$lib/utils/format';
	import { cn } from '$lib/utils';

	let {
		message,
		loading,
		error,
		folder,
		showRemote,
		onback,
		onaction,
		onshowimages,
		onretry
	}: {
		message: FullMessage | null;
		loading: boolean;
		error: string;
		folder: WebmailFolder | undefined;
		/** This message was loaded with remote images allowed. */
		showRemote: boolean;
		onback: () => void;
		onaction: (action: ViewAction, target?: string) => void;
		onshowimages: () => void;
		onretry: () => void;
	} = $props();

	const store = useMailStore();

	let paneH = $state(600);
	let detailsOpen = $state(false);
	let headingEl = $state<HTMLHeadingElement | null>(null);
	/** Native menu over links and selected text; ours everywhere else. */
	let ctxDisabled = $state(false);

	function onArticleContext(e: MouseEvent) {
		const t = e.target as Element | null;
		const sel = window.getSelection();
		ctxDisabled = !!t?.closest('a[href], input, textarea') || !!(sel && !sel.isCollapsed && sel.toString().trim());
	}

	let imagePolicy = $derived(normalizeImagePolicy(store.settings.remote_images));
	/** Remote images in this message come through the server's image proxy. */
	let proxied = $derived(!!message?.html && message.html.includes(IMAGE_PROXY_PATH));
	let isJunk = $derived(folder?.special_use === 'junk');
	let isDrafts = $derived(folder?.special_use === 'drafts');
	let hasArchive = $derived(store.folders.some((f) => f.special_use === 'archive') && folder?.special_use !== 'archive');
	let moveTargets = $derived(folderTree(store.folders).filter((f) => f.path !== folder?.path));
	let attachments = $derived((message?.attachments ?? []).filter((a) => !(a.inline && a.cid)));
	let unsubscribe = $derived(unsubscribeTarget(message?.list_unsubscribe));
	let auth = $derived(
		message?.auth
			? (['spf', 'dkim', 'dmarc'] as const)
					.map((k) => ({ k, v: message!.auth![k] }))
					.filter((x): x is { k: 'spf' | 'dkim' | 'dmarc'; v: string } => !!x.v)
			: []
	);
	let recipientsSummary = $derived.by(() => {
		if (!message) return '';
		const all = [...message.to, ...(message.cc ?? [])];
		const names = all.map((a) => (store.email && sameAddress(a.address, store.email) ? 'me' : displayName(a)));
		if (names.length <= 3) return names.join(', ');
		return `${names.slice(0, 2).join(', ')} and ${names.length - 2} others`;
	});

	// Move focus to the subject when a message opens (screen readers announce it).
	$effect(() => {
		if (message && headingEl && document.activeElement === document.body) headingEl.focus({ preventScroll: true });
	});

	function iconFor(a: MessageAttachment) {
		if (a.content_type.startsWith('image/')) return FileImage;
		if (/zip|compressed|tar|rar|7z/.test(a.content_type)) return FileArchive;
		if (a.content_type.startsWith('text/') || /pdf|word|document|sheet|presentation/.test(a.content_type)) return FileText;
		return FileIcon;
	}

	function isPreviewable(a: MessageAttachment) {
		return /^image\/(png|jpe?g|gif|webp)$/i.test(a.content_type) && a.size < 8 * 1024 * 1024;
	}

	function authClass(v: string) {
		const s = v.toLowerCase();
		if (s === 'pass') return 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400';
		if (s === 'fail' || s === 'permerror') return 'border-destructive/40 bg-destructive/10 text-destructive';
		if (s === 'softfail' || s === 'temperror') return 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-400';
		return 'text-muted-foreground';
	}

	async function trustSender() {
		const from = message?.from;
		if (!from) return;
		try {
			await webmailApi.createContact({ name: from.name ?? '', email: from.address });
			toast.success(`Added ${from.address} to your contacts: their images will be shown`);
		} catch (err) {
			// Already a contact is fine.
			if (!(err instanceof Error && /exist|duplicate|conflict/i.test(err.message))) {
				toast.error(err instanceof Error ? err.message : 'Could not add the contact');
				return;
			}
		}
		onshowimages();
	}

	function download(url: string) {
		const a = document.createElement('a');
		a.href = url;
		a.download = '';
		a.rel = 'noopener';
		document.body.appendChild(a);
		a.click();
		a.remove();
	}

	/**
	 * Print keeps the "HTML only in the sandboxed frame" rule: the print view
	 * is built with DOM text nodes (headers + the text part), never HTML.
	 */
	function print() {
		if (!message) return;
		const w = window.open('', '_blank', 'width=820,height=900');
		if (!w) {
			toast.error('Allow pop-ups for this site to print.');
			return;
		}
		const d = w.document;
		const csp = d.createElement('meta');
		csp.httpEquiv = 'Content-Security-Policy';
		csp.content = "default-src 'none'; style-src 'unsafe-inline'";
		d.head.appendChild(csp);
		const style = d.createElement('style');
		style.textContent =
			'body{font:13px/1.5 system-ui,sans-serif;color:#111;margin:32px}h1{font-size:18px;margin:0 0 12px}dl{display:grid;grid-template-columns:max-content 1fr;gap:2px 12px;margin:0 0 16px;padding-bottom:12px;border-bottom:1px solid #ccc}dt{color:#555}dd{margin:0}pre{white-space:pre-wrap;font:inherit}';
		d.head.appendChild(style);
		d.title = message.subject || '(no subject)';
		const h1 = d.createElement('h1');
		h1.textContent = message.subject || '(no subject)';
		d.body.appendChild(h1);
		const dl = d.createElement('dl');
		const rows: [string, string][] = [
			['From', message.from ? formatAddress(message.from) : ''],
			['To', formatAddressList(message.to)],
			...(message.cc?.length ? ([['Cc', formatAddressList(message.cc)]] as [string, string][]) : []),
			['Date', fullDate(message.date)],
			...(attachments.length ? ([['Attachments', attachments.map((a) => a.filename || 'attachment').join(', ')]] as [string, string][]) : [])
		];
		for (const [k, v] of rows) {
			const dt = d.createElement('dt');
			dt.textContent = k;
			const dd = d.createElement('dd');
			dd.textContent = v;
			dl.append(dt, dd);
		}
		d.body.appendChild(dl);
		const pre = d.createElement('pre');
		pre.textContent = message.text?.trim() || (message.html ? htmlToText(message.html) : '');
		d.body.appendChild(pre);
		w.focus();
		w.print();
	}
</script>

<div class="flex h-full min-h-0 flex-col bg-background">
	<!-- Toolbar -->
	<div class="flex h-12 shrink-0 items-center gap-0.5 border-b px-2" role="toolbar" aria-label="Message actions">
		<IconAction label="Back to list" icon={ArrowLeft} shortcut="u" onclick={onback} class="lg:hidden" testid="wm-back" />
		{#if message}
			{#if isDrafts}
				<Button size="sm" class="mr-1 h-8" onclick={() => onaction('edit_draft')}><Pencil class="h-4 w-4" /> Edit draft</Button>
			{:else}
				<IconAction label="Reply" icon={Reply} shortcut="r" onclick={() => onaction('reply')} testid="wm-reply" />
				<IconAction label="Reply all" icon={ReplyAll} shortcut="a" onclick={() => onaction('reply_all')} testid="wm-reply-all" />
				<IconAction label="Forward" icon={Forward} shortcut="f" onclick={() => onaction('forward')} testid="wm-forward" />
			{/if}
			<span class="mx-1 h-5 w-px bg-border" aria-hidden="true"></span>
			{#if hasArchive}
				<IconAction label="Archive" icon={Archive} shortcut="e" onclick={() => onaction('archive')} testid="wm-archive" />
			{/if}
			<IconAction label="Delete" icon={Trash2} shortcut="#" onclick={() => onaction('delete')} testid="wm-delete" />
			{#if isJunk}
				<IconAction label="Not spam" icon={ShieldCheck} onclick={() => onaction('notspam')} testid="wm-not-spam" />
			{:else if !isDrafts}
				<IconAction label="Report spam" icon={OctagonAlert} onclick={() => onaction('spam')} testid="wm-spam" />
			{/if}
			<DropdownMenu.Root>
				<DropdownMenu.Trigger>
					{#snippet child({ props })}
						<Button {...props} variant="ghost" size="icon" class="h-8 w-8" aria-label="Move to folder" title="Move to folder" data-testid="wm-move">
							<FolderInput class="h-4 w-4" />
						</Button>
					{/snippet}
				</DropdownMenu.Trigger>
				<DropdownMenu.Content align="start" class="max-h-80 w-56 overflow-y-auto">
					<DropdownMenu.Label>Move to</DropdownMenu.Label>
					{#each moveTargets as t (t.path)}
						<DropdownMenu.Item onclick={() => onaction('move', t.path)} data-testid="wm-move-target">
							<span style="padding-left: {t.depth * 12}px" class="truncate">{folderLabel(t)}</span>
						</DropdownMenu.Item>
					{/each}
				</DropdownMenu.Content>
			</DropdownMenu.Root>
			<span class="ml-auto"></span>
			<IconAction
				label={message.flags.flagged ? 'Remove star' : 'Star'}
				icon={Star}
				shortcut="s"
				pressed={message.flags.flagged}
				iconClass={message.flags.flagged ? 'fill-amber-400 text-amber-400' : ''}
				onclick={() => onaction(message!.flags.flagged ? 'unstar' : 'star')}
				testid="wm-star"
			/>
			<DropdownMenu.Root>
				<DropdownMenu.Trigger>
					{#snippet child({ props })}
						<Button {...props} variant="ghost" size="icon" class="h-8 w-8" aria-label="More actions" data-testid="wm-more">
							<MoreVertical class="h-4 w-4" />
						</Button>
					{/snippet}
				</DropdownMenu.Trigger>
				<DropdownMenu.Content align="end" class="w-52">
					<DropdownMenu.Item onclick={() => onaction('unread')} data-testid="wm-mark-unread"><Mail class="h-4 w-4" /> Mark as unread</DropdownMenu.Item>
					<DropdownMenu.Item onclick={print}><Printer class="h-4 w-4" /> Print</DropdownMenu.Item>
					<DropdownMenu.Item onclick={() => download(rawMessageUrl(message!.folder, message!.uid))}>
						<Download class="h-4 w-4" /> Download (.eml)
					</DropdownMenu.Item>
					{#if isJunk || message.spam?.is_spam}
						<DropdownMenu.Item onclick={() => onaction('notspam')}><InboxIcon class="h-4 w-4" /> Not spam</DropdownMenu.Item>
					{/if}
				</DropdownMenu.Content>
			</DropdownMenu.Root>
		{/if}
	</div>

	<!-- Body -->
	<div class="min-h-0 flex-1 overflow-y-auto" bind:clientHeight={paneH} data-testid="wm-reading-pane">
		{#if loading && !message}
			<div class="space-y-4 p-6" aria-busy="true" aria-label="Loading message">
				<Skeleton class="h-6 w-2/3" />
				<div class="flex gap-3">
					<Skeleton class="h-11 w-11 rounded-full" />
					<div class="flex-1 space-y-2"><Skeleton class="h-4 w-1/3" /><Skeleton class="h-3 w-1/4" /></div>
				</div>
				<Skeleton class="h-64 w-full" />
			</div>
		{:else if error && !message}
			<EmptyState icon={MailX} title="Could not open this message" description={error}>
				{#snippet actions()}
					<Button variant="outline" size="sm" onclick={onretry}><RefreshCw class="h-4 w-4" /> Try again</Button>
				{/snippet}
			</EmptyState>
		{:else if message}
			<ContextMenu.Root>
			<ContextMenu.Trigger disabled={ctxDisabled} oncontextmenu={onArticleContext}>
				{#snippet child({ props })}
			<article {...props} class="px-4 pb-6 pt-4 outline-none md:px-6" aria-labelledby="wm-subject-heading" data-testid="wm-article">
				<h2
					id="wm-subject-heading"
					bind:this={headingEl}
					tabindex="-1"
					class="mb-4 break-words text-xl font-semibold leading-snug outline-none"
					data-testid="wm-subject"
				>
					{message.subject || '(no subject)'}
				</h2>

				{#if message.spam?.is_spam || isJunk}
					<div class="mb-4 flex flex-wrap items-center gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-800 dark:text-amber-300" role="alert" data-testid="wm-spam-warning">
						<OctagonAlert class="h-4 w-4 shrink-0" />
						<span class="flex-1">
							This message looks like spam{#if message.spam?.score != null} (score {message.spam.score.toFixed(1)}){/if}. Be careful with links and attachments.
						</span>
						<Button variant="outline" size="sm" class="h-7" onclick={() => onaction('notspam')}>Not spam</Button>
					</div>
				{/if}

				<div class="flex items-start gap-3">
					<MailAvatar address={message.from} size="lg" />
					<div class="min-w-0 flex-1">
						<div class="flex min-w-0 flex-col sm:flex-row sm:items-baseline sm:gap-x-2">
							{#if message.from?.name}
								<span class="truncate font-semibold" title={message.from.address} data-testid="wm-from">{displayName(message.from)}</span>
								<span class="min-w-0 break-all text-sm text-muted-foreground sm:truncate sm:break-normal" title={message.from.address}
									>&lt;{message.from.address}&gt;</span
								>
							{:else}
								<!-- Bare address: wrap anywhere rather than at the hyphen of a long domain. -->
								<span class="min-w-0 break-all font-semibold sm:truncate sm:break-normal" title={message.from?.address ?? ''} data-testid="wm-from"
									>{displayName(message.from)}</span
								>
							{/if}
						</div>
						<button
							type="button"
							class="flex max-w-full items-center gap-1 text-left text-sm text-muted-foreground hover:text-foreground"
							aria-expanded={detailsOpen}
							aria-controls="wm-msg-details"
							onclick={() => (detailsOpen = !detailsOpen)}
						>
							<span class="truncate">to {recipientsSummary || '(no recipients)'}</span>
							{#if detailsOpen}<ChevronUp class="h-3.5 w-3.5 shrink-0" />{:else}<ChevronDown class="h-3.5 w-3.5 shrink-0" />{/if}
						</button>
						<!-- Narrow screens: the date gets its own line under the sender. -->
						<p class="mt-0.5 text-xs text-muted-foreground sm:hidden" data-testid="wm-date-narrow">
							<time datetime={message.date ?? undefined}>{fullDate(message.date)}</time>
							{#if relativeDate(message.date)}<span aria-hidden="true">&nbsp;·&nbsp;</span>{relativeDate(message.date)}{/if}
						</p>
					</div>
					<div class="hidden shrink-0 text-right text-xs text-muted-foreground sm:block">
						<time datetime={message.date ?? undefined} title={fullDate(message.date)}>{fullDate(message.date)}</time>
						<div>{relativeDate(message.date)}</div>
					</div>
				</div>

				{#if detailsOpen}
					<dl id="wm-msg-details" class="mt-3 grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1 rounded-lg bg-muted/50 p-3 text-xs" data-testid="wm-details">
						<dt class="text-muted-foreground">From</dt>
						<dd class="break-all">{message.from ? formatAddress(message.from) : ''}</dd>
						{#if message.reply_to?.length}
							<dt class="text-muted-foreground">Reply-To</dt>
							<dd class="break-all">{formatAddressList(message.reply_to)}</dd>
						{/if}
						<dt class="text-muted-foreground">To</dt>
						<dd class="break-all">{formatAddressList(message.to)}</dd>
						{#if message.cc?.length}
							<dt class="text-muted-foreground">Cc</dt>
							<dd class="break-all">{formatAddressList(message.cc)}</dd>
						{/if}
						{#if message.bcc?.length}
							<dt class="text-muted-foreground">Bcc</dt>
							<dd class="break-all">{formatAddressList(message.bcc)}</dd>
						{/if}
						<dt class="text-muted-foreground">Date</dt>
						<dd>{fullDate(message.date)}</dd>
						{#if auth.length}
							<dt class="text-muted-foreground">Security</dt>
							<dd class="flex flex-wrap gap-1">
								{#each auth as a (a.k)}
									<span class={cn('rounded border px-1.5 py-px text-[11px] font-medium uppercase', authClass(a.v))}>{a.k} {a.v}</span>
								{/each}
							</dd>
						{/if}
					</dl>
				{:else if auth.length}
					<div class="mt-2 flex flex-wrap gap-1 pl-14" aria-label="Sender authentication" data-testid="wm-auth">
						{#each auth as a (a.k)}
							<span class={cn('rounded border px-1.5 py-px text-[10px] font-medium uppercase', authClass(a.v))} title="{a.k.toUpperCase()}: {a.v}">{a.k} {a.v}</span>
						{/each}
					</div>
				{/if}

				{#if unsubscribe}
					<p class="mt-3 text-xs text-muted-foreground">
						Mailing list —
						{#if unsubscribe.kind === 'url'}
							<a href={unsubscribe.href} target="_blank" rel="noopener noreferrer" class="text-primary underline-offset-2 hover:underline">Unsubscribe</a>
						{:else}
							<button
								type="button"
								class="text-primary underline-offset-2 hover:underline"
								onclick={() => {
									const u = new URL(unsubscribe!.href);
									store.openCompose({
										mode: 'new',
										to: [{ name: null, address: decodeURIComponent(u.pathname) }],
										subject: u.searchParams.get('subject') ?? 'unsubscribe',
										body: u.searchParams.get('body') ?? ''
									});
								}}>Unsubscribe by email</button
							>
						{/if}
					</p>
				{/if}

				{#if message.html && message.remote_images_blocked && !showRemote}
					<div class="mt-4 flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border bg-muted/50 px-3 py-2 text-sm" role="status" data-testid="wm-remote-blocked">
						<ImageOff class="h-4 w-4 shrink-0 text-muted-foreground" />
						<span class="min-w-[12rem] flex-1">
							Images in this message are hidden to protect your privacy.
							<a href="/webmail/settings?tab=reading" class="whitespace-nowrap text-xs text-primary underline-offset-2 hover:underline" data-testid="wm-image-settings-link">Image settings</a>
						</span>
						<Button variant="outline" size="sm" class="h-7" onclick={onshowimages} data-testid="wm-show-images">Show images</Button>
						{#if imagePolicy === 'contacts' && message.from}
							<Button variant="ghost" size="sm" class="h-7 max-w-full" onclick={trustSender} data-testid="wm-trust-sender">
								<span class="truncate">Always show images from {displayName(message.from)}</span>
							</Button>
						{/if}
					</div>
				{:else if proxied}
					<p class="mt-3 flex items-center gap-1.5 text-xs text-muted-foreground" data-testid="wm-image-proxy-note">
						<ShieldCheck class="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
						Images loaded through a privacy proxy
						<Tooltip.Root>
							<Tooltip.Trigger>
								{#snippet child({ props })}
									<button {...props} type="button" class="rounded-full p-0.5 hover:text-foreground" aria-label="About the privacy proxy">
										<Info class="h-3.5 w-3.5" />
									</button>
								{/snippet}
							</Tooltip.Trigger>
							<Tooltip.Content class="max-w-xs text-xs">
								The mail server fetched these images for you, so the sender can't see your IP address, location or browser.
								<a href="/webmail/settings?tab=reading" class="underline">Change</a>
							</Tooltip.Content>
						</Tooltip.Root>
					</p>
				{/if}

				{#if attachments.length}
					<section class="mt-4" aria-label="Attachments">
						<h3 class="mb-2 text-xs font-medium text-muted-foreground">
							{attachments.length} attachment{attachments.length === 1 ? '' : 's'}
						</h3>
						<ul class="grid grid-cols-[repeat(auto-fill,minmax(13rem,1fr))] gap-2" data-testid="wm-attachments">
							{#each attachments as a (a.part)}
								{@const Icon = iconFor(a)}
								<!-- The whole card downloads the file: people click the name or
								     the icon, not only the small arrow. -->
								<li>
									<a
										href={attachmentUrl(message.folder, message.uid, a.part)}
										download={a.filename || ''}
										class="group/att flex items-center gap-2 rounded-lg border p-2 transition-colors hover:bg-accent/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
										title="Download {a.filename || 'attachment'}"
										data-testid="wm-attachment-download"
									>
										{#if isPreviewable(a)}
											<img
												src={attachmentUrl(message.folder, message.uid, a.part, true)}
												alt=""
												loading="lazy"
												class="h-10 w-10 shrink-0 rounded object-cover"
											/>
										{:else}
											<span class="flex h-10 w-10 shrink-0 items-center justify-center rounded bg-muted">
												<Icon class="h-5 w-5 text-muted-foreground" />
											</span>
										{/if}
										<span class="min-w-0 flex-1">
											<span class="block truncate text-sm">{a.filename || 'attachment'}</span>
											<span class="block text-xs text-muted-foreground">{formatBytes(a.size)}</span>
										</span>
										<span class="flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-muted-foreground group-hover/att:text-foreground" aria-hidden="true">
											<Download class="h-4 w-4" />
										</span>
									</a>
								</li>
							{/each}
						</ul>
					</section>
				{/if}

				<div class="mt-4">
					{#if message.html}
						<MessageFrame
							html={message.html}
							height={paneH - 32}
							dark={mode.current === 'dark'}
							title="Message: {message.subject || '(no subject)'}"
						/>
					{:else if message.text}
						<PlainTextBody text={message.text} />
					{:else}
						<p class="text-sm italic text-muted-foreground">This message has no text.</p>
					{/if}
				</div>
			</article>
				{/snippet}
			</ContextMenu.Trigger>
			<ContextMenu.Content class="w-60 max-w-[calc(100vw-1rem)]" {...MENU_PLACEMENT} data-testid="wm-view-menu">
				<MessageContextItems
					refs={[{ folder: message.folder, uid: message.uid }]}
					anyUnread={!message.flags.seen}
					allFlagged={message.flags.flagged}
					{folder}
					folders={store.folders}
					onaction={(a, _refs, t) => onaction(a, t)}
				/>
			</ContextMenu.Content>
			</ContextMenu.Root>
		{:else}
			<div class="flex h-full flex-col items-center justify-center gap-2 p-8 text-center text-muted-foreground">
				<Mail class="h-10 w-10 opacity-40" aria-hidden="true" />
				<p class="text-sm">Select a message to read it</p>
				<p class="text-xs">Tip: press <kbd class="rounded border px-1 font-mono">?</kbd> for keyboard shortcuts</p>
			</div>
		{/if}
	</div>
</div>
