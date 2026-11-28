<script lang="ts">
	import { onMount, tick, untrack } from 'svelte';
	import type { Editor } from '@tiptap/core';
	import { toast } from 'svelte-sonner';
	import { Loader2, Paperclip, Send, Trash2, X, Upload, FileText, CircleAlert } from '@lucide/svelte';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as AlertDialog from '$lib/components/ui/alert-dialog';
	import { Button, buttonVariants } from '$lib/components/ui/button';
	import { Progress } from '$lib/components/ui/progress';
	import RecipientInput from './recipient-input.svelte';
	import RichEditor from './rich-editor.svelte';
	import {
		errorMessage,
		normalizeReferences,
		webmailApi,
		WebmailApiError,
		type ComposePayload,
		type MailAddress,
		type MessageAttachment,
		type WebmailUpload
	} from '$lib/api/webmail';
	import type { ComposeInit } from '$lib/webmail/mail-store.svelte';
	import { useMailStore } from '$lib/webmail/mail-store.svelte';
	import {
		dedupeAddresses,
		forwardHeaderHtml,
		forwardSubject,
		isValidEmail,
		originalBodyHtml,
		quoteHeaderHtml,
		replySubject,
		sameAddress,
		textToHtml
	} from '$lib/webmail/utils';
	import { formatBytes } from '$lib/utils/format';
	import { cn } from '$lib/utils';

	let { init, onclose }: { init: ComposeInit; onclose: () => void } = $props();

	const store = useMailStore();
	const MAX_RECIPIENTS = 100;
	const AUTOSAVE_MS = 10_000;

	interface PendingUpload {
		key: string;
		name: string;
		size: number;
		progress: number;
		status: 'uploading' | 'done' | 'error';
		error?: string;
		overQuota?: boolean;
		upload?: WebmailUpload;
		ctrl?: AbortController;
	}
	interface ForwardedAttachment extends MessageAttachment {
		folder: string;
		uid: number;
	}

	// ── Initial state (the layout remounts this component for every compose) ──
	const start = untrack(() => buildInitial(init));

	let open = $state(true);
	let to = $state<MailAddress[]>(start.to);
	let cc = $state<MailAddress[]>(start.cc);
	let bcc = $state<MailAddress[]>(start.bcc);
	let showCc = $state(start.cc.length > 0);
	let showBcc = $state(start.bcc.length > 0);
	let subject = $state(start.subject);
	let html = $state(start.html);
	let text = $state('');
	let uploads = $state<PendingUpload[]>([]);
	let forwards = $state<ForwardedAttachment[]>(start.forwards);
	let draftUid = $state<number | undefined>(start.draftUid);
	let dirty = $state(false);
	let changeSeq = 0;
	let saving = $state(false);
	let sending = $state(false);
	let lastSaved = $state<Date | null>(null);
	let saveError = $state('');
	/** Autosave retry after `mail_unavailable` (5 s, 10 s, 20 s … capped at 60 s). */
	let retryTimer: ReturnType<typeof setTimeout> | undefined;
	let retryAttempt = 0;
	/** `changeSeq` of a save that failed for good (quota, validation): wait for an edit. */
	let failedSeq: number | null = null;
	let dragDepth = $state(0);
	let confirmDiscard = $state(false);
	let confirmNoSubject = $state(false);
	let editor = $state<Editor | null>(null);
	let toInput = $state<HTMLInputElement | null>(null);
	let toField = $state<RecipientInput | null>(null);
	let ccField = $state<RecipientInput | null>(null);
	let bccField = $state<RecipientInput | null>(null);
	let subjectInput = $state<HTMLInputElement | null>(null);
	let fileInput = $state<HTMLInputElement | null>(null);

	const TITLES = { new: 'New message', reply: 'Reply', reply_all: 'Reply all', forward: 'Forward', draft: 'Draft' } as const;
	let title = $derived(TITLES[init.mode]);

	function buildInitial(i: ComposeInit) {
		const s = store.settings;
		const me = store.email;
		const sig = s.signature_html?.trim() ? `<p></p>${s.signature_html}` : '';
		const o = i.original;
		const base = {
			to: i.to ?? ([] as MailAddress[]),
			cc: [] as MailAddress[],
			bcc: [] as MailAddress[],
			subject: i.subject ?? '',
			html: `<p></p>${sig}`,
			forwards: [] as ForwardedAttachment[],
			draftUid: undefined as number | undefined,
			inReplyTo: undefined as string | undefined,
			references: undefined as string[] | undefined,
			replyToUid: undefined as number | undefined,
			replyFolder: undefined as string | undefined
		};
		if (i.body) base.html = `${textToHtml(i.body)}${sig}`;
		if (!o) return base;

		const refs = [...normalizeReferences(o.references), ...(o.message_id ? [o.message_id] : [])];
		const quoted = `${quoteHeaderHtml(o)}<blockquote>${originalBodyHtml(o)}</blockquote>`;
		const fromMe = !!o.from && !!me && sameAddress(o.from.address, me);

		if (i.mode === 'reply' || i.mode === 'reply_all') {
			const replyTo = fromMe ? o.to : o.reply_to?.length ? o.reply_to : o.from ? [o.from] : [];
			let rcpt = [...replyTo];
			let copy: MailAddress[] = [];
			if (i.mode === 'reply_all') {
				rcpt = dedupeAddresses([...replyTo, ...o.to], [me]);
				copy = dedupeAddresses(o.cc ?? [], [me, ...rcpt.map((r) => r.address)]);
			}
			base.to = dedupeAddresses(rcpt, fromMe ? [] : [me]);
			if (base.to.length === 0) base.to = rcpt;
			base.cc = copy;
			base.subject = replySubject(o.subject);
			base.html = store.settings.reply_quote === 'bottom' ? `${quoted}<p></p>${sig}` : `<p></p>${sig}${quoted}`;
			base.inReplyTo = o.message_id ?? undefined;
			base.references = refs.length ? refs : undefined;
			base.replyToUid = o.uid;
			base.replyFolder = o.folder;
		} else if (i.mode === 'forward') {
			base.subject = forwardSubject(o.subject);
			base.html = `<p></p>${sig}${forwardHeaderHtml(o)}${originalBodyHtml(o)}`;
			base.forwards = o.attachments.filter((a) => !a.inline || !a.cid).map((a) => ({ ...a, folder: o.folder, uid: o.uid }));
		} else if (i.mode === 'draft') {
			base.to = o.to ?? [];
			base.cc = o.cc ?? [];
			base.bcc = o.bcc ?? [];
			base.subject = o.subject ?? '';
			base.html = o.html ? originalBodyHtml(o) : textToHtml(o.text ?? '');
			base.forwards = o.attachments.filter((a) => !a.inline || !a.cid).map((a) => ({ ...a, folder: o.folder, uid: o.uid }));
			base.draftUid = o.uid;
			base.inReplyTo = o.in_reply_to ?? undefined;
			base.references = normalizeReferences(o.references);
		}
		return base;
	}

	const meta = {
		inReplyTo: start.inReplyTo,
		references: start.references,
		replyToUid: start.replyToUid,
		replyFolder: start.replyFolder
	};

	function markDirty() {
		dirty = true;
		changeSeq++;
	}

	let uploading = $derived(uploads.some((u) => u.status === 'uploading'));
	let hasContent = $derived(
		to.length + cc.length + bcc.length > 0 || subject.trim() !== '' || text.trim() !== '' || uploads.length > 0
	);
	let recipientCount = $derived(to.length + cc.length + bcc.length);
	let invalid = $derived([...to, ...cc, ...bcc].filter((a) => !isValidEmail(a.address)));

	function payload(): ComposePayload {
		const p: ComposePayload = {
			to: $state.snapshot(to),
			cc: $state.snapshot(cc),
			bcc: $state.snapshot(bcc),
			subject: subject.trim(),
			html: editor?.getHTML() ?? html,
			text: editor?.getText({ blockSeparator: '\n\n' }) ?? text,
			attachments: uploads.filter((u) => u.status === 'done' && u.upload).map((u) => u.upload!.id)
		};
		if (forwards.length) p.forward_attachments = forwards.map((f) => ({ folder: f.folder, uid: f.uid, part: f.part }));
		if (meta.inReplyTo) p.in_reply_to = meta.inReplyTo;
		if (meta.references?.length) p.references = meta.references;
		if (meta.replyToUid !== undefined) p.reply_to_uid = meta.replyToUid;
		if (meta.replyFolder) p.reply_folder = meta.replyFolder;
		if (draftUid !== undefined) p.draft_uid = draftUid;
		return p;
	}

	// ── Drafts ──────────────────────────────────────────────────────────────

	async function saveDraft(silent = true): Promise<boolean> {
		if (saving || sending) return false;
		saving = true;
		const seq = changeSeq;
		const oldUid = draftUid;
		try {
			const res = await webmailApi.saveDraft(payload());
			draftUid = res?.uid ?? draftUid;
			if (seq === changeSeq) dirty = false;
			lastSaved = new Date();
			saveError = '';
			clearRetry();
			failedSeq = null;
			if (draftUid !== undefined) await remapDraftAttachments(oldUid, draftUid);
			const drafts = store.special('drafts');
			if (drafts) store.notifyChanged(drafts.path);
			return true;
		} catch (err) {
			saveError = draftErrorText(err);
			if (!silent) toast.error(`Draft not saved: ${saveError}`);
			if (err instanceof WebmailApiError && err.code === 'mail_unavailable') {
				failedSeq = null;
				scheduleRetry();
			} else {
				clearRetry();
				failedSeq = seq;
			}
			return false;
		} finally {
			saving = false;
		}
	}

	function draftErrorText(err: unknown): string {
		if (err instanceof WebmailApiError) {
			if (err.code === 'over_quota' || err.status === 507) return 'Mailbox full — delete mail or empty Trash to save drafts';
			if (err.code === 'mail_unavailable') return 'Mail server not reachable — retrying';
		}
		return errorMessage(err, 'Something went wrong');
	}

	function clearRetry() {
		clearTimeout(retryTimer);
		retryTimer = undefined;
		retryAttempt = 0;
	}

	function scheduleRetry() {
		clearTimeout(retryTimer);
		const delay = Math.min(60_000, 5_000 * 2 ** retryAttempt);
		retryAttempt++;
		retryTimer = setTimeout(() => {
			retryTimer = undefined;
			if (!open || sending) return;
			if (saving || uploading) return scheduleRetry();
			if (dirty && hasContent) void saveDraft(true);
		}, delay);
	}

	$effect(() => () => clearTimeout(retryTimer));

	/**
	 * A resumed draft's own attachments are referenced as parts of the old
	 * draft message, which the server replaces on every save. Point them at
	 * the new draft (matched by filename and size).
	 */
	async function remapDraftAttachments(oldUid: number | undefined, newUid: number) {
		const drafts = store.special('drafts');
		if (oldUid === undefined || oldUid === newUid || !drafts) return;
		if (!forwards.some((f) => f.folder === drafts.path && f.uid === oldUid)) return;
		try {
			const fresh = await webmailApi.getMessage(drafts.path, newUid, { peek: true });
			const pool = [...fresh.attachments];
			forwards = forwards.map((f) => {
				if (f.folder !== drafts.path || f.uid !== oldUid) return f;
				const i = pool.findIndex((a) => a.filename === f.filename && a.size === f.size);
				if (i < 0) return f;
				const [hit] = pool.splice(i, 1);
				return { ...f, uid: newUid, part: hit!.part };
			});
		} catch {
			// keep the old references; sending will report a missing part
		}
	}

	$effect(() => {
		const id = setInterval(() => {
			// A pending backoff retry owns the next attempt; a hard failure waits for an edit.
			if (retryTimer !== undefined || failedSeq === changeSeq) return;
			if (dirty && hasContent && !saving && !sending && !uploading) void saveDraft(true);
		}, AUTOSAVE_MS);
		return () => clearInterval(id);
	});

	// ── Attachments ─────────────────────────────────────────────────────────

	function addFiles(files: File[] | FileList | null | undefined) {
		for (const file of Array.from(files ?? [])) {
			const ctrl = new AbortController();
			const item: PendingUpload = {
				key: `${Date.now()}-${Math.random().toString(36).slice(2)}`,
				name: file.name || 'attachment',
				size: file.size,
				progress: 0,
				status: 'uploading',
				ctrl
			};
			uploads = [...uploads, item];
			markDirty();
			const key = item.key;
			webmailApi
				.upload(
					file,
					(f) => {
						const u = uploads.find((x) => x.key === key);
						if (u) u.progress = Math.round(f * 100);
					},
					ctrl.signal
				)
				.then((up) => {
					const u = uploads.find((x) => x.key === key);
					if (!u) {
						// removed while uploading
						void webmailApi.deleteUpload(up.id).catch(() => undefined);
						return;
					}
					u.status = 'done';
					u.progress = 100;
					u.upload = up;
					u.ctrl = undefined;
				})
				.catch((err) => {
					if (err instanceof DOMException && err.name === 'AbortError') return;
					const u = uploads.find((x) => x.key === key);
					if (u) {
						u.status = 'error';
						u.error = errorMessage(err, 'Upload failed');
						u.overQuota = err instanceof WebmailApiError && (err.code === 'over_quota' || err.status === 507);
					}
					// Over quota is explained on the attachment card itself.
					if (!u?.overQuota) toast.error(errorMessage(err, `Could not attach ${file.name}`));
				});
		}
	}

	function removeUpload(key: string) {
		const u = uploads.find((x) => x.key === key);
		if (!u) return;
		u.ctrl?.abort();
		if (u.upload) void webmailApi.deleteUpload(u.upload.id).catch(() => undefined);
		uploads = uploads.filter((x) => x.key !== key);
		markDirty();
	}

	function removeForward(part: string, uid: number) {
		forwards = forwards.filter((f) => !(f.part === part && f.uid === uid));
		markDirty();
	}

	function onDragEnter(e: DragEvent) {
		if (e.dataTransfer?.types.includes('Files')) {
			e.preventDefault();
			dragDepth++;
		}
	}
	function onDragOver(e: DragEvent) {
		if (e.dataTransfer?.types.includes('Files')) {
			e.preventDefault();
			e.dataTransfer.dropEffect = 'copy';
		}
	}
	function onDragLeave(e: DragEvent) {
		if (e.dataTransfer?.types.includes('Files')) dragDepth = Math.max(0, dragDepth - 1);
	}
	function onDrop(e: DragEvent) {
		if (!e.dataTransfer?.files.length) return;
		e.preventDefault();
		dragDepth = 0;
		addFiles(e.dataTransfer.files);
	}

	// ── Send / close / discard ──────────────────────────────────────────────

	async function send(skipSubjectCheck = false) {
		if (sending) return;
		toField?.flush();
		ccField?.flush();
		bccField?.flush();
		if (recipientCount === 0) {
			toast.error('Add at least one recipient.');
			toInput?.focus();
			return;
		}
		if (invalid.length) {
			toast.error(`Check the address${invalid.length > 1 ? 'es' : ''}: ${invalid.map((a) => a.address).join(', ')}`);
			return;
		}
		if (recipientCount > MAX_RECIPIENTS) {
			toast.error(`A message can have at most ${MAX_RECIPIENTS} recipients.`);
			return;
		}
		if (uploading) {
			toast.info('Wait for the attachments to finish uploading.');
			return;
		}
		if (uploads.some((u) => u.status === 'error')) {
			toast.error('Remove the attachments that failed to upload.');
			return;
		}
		if (!skipSubjectCheck && !subject.trim()) {
			confirmNoSubject = true;
			return;
		}
		sending = true;
		try {
			const res = await webmailApi.send(payload());
			if (res?.sent_copy_failed) {
				const full = !res.warning_code || res.warning_code === 'over_quota';
				toast.warning(`Sent, but a copy could not be saved to Sent${full ? ' (mailbox full)' : ''}`, { duration: 8000 });
			} else {
				toast.success('Message sent');
			}
			const sent = store.special('sent');
			if (sent) store.notifyChanged(sent.path);
			const drafts = store.special('drafts');
			if (drafts && draftUid !== undefined) store.notifyChanged(drafts.path);
			if (meta.replyFolder) store.notifyChanged(meta.replyFolder);
			void store.loadFolders();
			finish();
		} catch (err) {
			const msg =
				err instanceof WebmailApiError && err.status === 429
					? 'Sending limit reached. Try again later.'
					: errorMessage(err, 'The message was not sent.');
			toast.error(`Not sent: ${msg}`);
		} finally {
			sending = false;
		}
	}

	/** Close: keep the work as a draft when anything was typed. */
	async function requestClose() {
		if (sending) return;
		if (dirty && hasContent) {
			for (const u of uploads) if (u.status === 'uploading') u.ctrl?.abort();
			uploads = uploads.filter((u) => u.status === 'done');
			const ok = await saveDraft(false);
			if (!ok) return;
			toast.success('Saved to Drafts');
		} else if (draftUid !== undefined && lastSaved) {
			toast.success('Saved to Drafts');
		}
		finish();
	}

	async function discard() {
		for (const u of uploads) {
			u.ctrl?.abort();
			if (u.upload) void webmailApi.deleteUpload(u.upload.id).catch(() => undefined);
		}
		const drafts = store.special('drafts');
		// A resumed draft that was never edited stays where it was.
		const ownDraft = draftUid !== undefined && (init.mode !== 'draft' || lastSaved !== null);
		if (ownDraft && drafts) {
			try {
				await webmailApi.delete(drafts.path, [draftUid!]);
				store.notifyChanged(drafts.path);
			} catch {
				// the draft stays in Drafts
			}
		}
		toast('Draft discarded');
		finish();
	}

	function requestDiscard() {
		if (!hasContent && draftUid === undefined) {
			finish();
			return;
		}
		confirmDiscard = true;
	}

	function finish() {
		open = false;
		onclose();
	}

	function onKeydown(e: KeyboardEvent) {
		if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
			e.preventDefault();
			void send();
		}
	}

	async function focusInitial() {
		await tick();
		if (to.length === 0) toInput?.focus();
		else if (!subject.trim()) subjectInput?.focus();
		else focusEditor();
	}

	function focusEditor() {
		if (!editor) return;
		if (init.mode !== 'draft' && store.settings.reply_quote === 'bottom' && (init.mode === 'reply' || init.mode === 'reply_all')) {
			let target: number | null = null;
			editor.state.doc.forEach((node, offset) => {
				if (node.type.name === 'blockquote') target = offset + node.nodeSize + 1;
			});
			editor.commands.focus(target ?? 'end');
		} else {
			editor.commands.focus('start');
		}
	}

	onMount(() => {
		const beforeUnload = (e: BeforeUnloadEvent) => {
			if (dirty && hasContent) e.preventDefault();
		};
		window.addEventListener('beforeunload', beforeUnload);
		return () => window.removeEventListener('beforeunload', beforeUnload);
	});

	let savedLabel = $derived(
		saving
			? 'Saving…'
			: saveError
				? 'Draft not saved'
				: lastSaved
					? `Draft saved ${lastSaved.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' })}`
					: ''
	);
</script>

<Dialog.Root
	bind:open={
		() => open,
		(v) => {
			// Escape / close: keep the work as a draft (finish() closes for real).
			if (!v) void requestClose();
		}
	}
>
	<Dialog.Content
		showCloseButton={false}
		interactOutsideBehavior="ignore"
		onOpenAutoFocus={(e) => {
			e.preventDefault();
			void focusInitial();
		}}
		class="flex h-dvh max-h-dvh w-screen max-w-none flex-col gap-0 overflow-hidden rounded-none border-0 p-0 sm:max-w-none md:h-[min(86vh,880px)] md:w-[min(58rem,calc(100vw-4rem))] md:max-w-none md:rounded-xl md:border"
		data-testid="wm-compose"
		onkeydown={onKeydown}
		ondragenter={onDragEnter}
		ondragover={onDragOver}
		ondragleave={onDragLeave}
		ondrop={onDrop}
	>
		<header class="flex items-center gap-2 border-b bg-muted/40 px-4 py-2.5">
			<Dialog.Title class="text-sm font-semibold">{title}</Dialog.Title>
			<Dialog.Description class="sr-only">
				Write an email. Press Control+Enter to send, Escape to close and keep a draft.
			</Dialog.Description>
			<span
				class="ml-auto line-clamp-2 min-w-0 text-right text-xs leading-tight text-muted-foreground"
				aria-live="polite"
				title={saveError && !saving ? `Draft not saved: ${saveError}` : undefined}
				data-testid="wm-draft-status"
			>
				{#if saveError && !saving}<CircleAlert class="mr-1 inline h-3 w-3 align-[-2px] text-destructive" />{/if}{savedLabel}{#if saveError && !saving}<span
						class="text-foreground/80"
						data-testid="wm-draft-error">: {saveError}</span
					>{/if}
			</span>
			<Button variant="ghost" size="icon" class="h-7 w-7" onclick={() => void requestClose()} aria-label="Close (keeps a draft)">
				<X class="h-4 w-4" />
			</Button>
		</header>

		<div class="shrink-0">
			<RecipientInput bind:this={toField} id="wm-to" label="To" bind:value={to} bind:inputEl={toInput} onchange={markDirty}>
				{#snippet trailing()}
					<div class="flex shrink-0 gap-1 pt-1 text-xs">
						{#if !showCc}
							<button type="button" class="rounded px-1.5 py-0.5 text-muted-foreground hover:bg-accent hover:text-foreground" onclick={() => (showCc = true)}>Cc</button>
						{/if}
						{#if !showBcc}
							<button type="button" class="rounded px-1.5 py-0.5 text-muted-foreground hover:bg-accent hover:text-foreground" onclick={() => (showBcc = true)}>Bcc</button>
						{/if}
					</div>
				{/snippet}
			</RecipientInput>
			{#if showCc}
				<RecipientInput bind:this={ccField} id="wm-cc" label="Cc" bind:value={cc} onchange={markDirty} />
			{/if}
			{#if showBcc}
				<RecipientInput bind:this={bccField} id="wm-bcc" label="Bcc" bind:value={bcc} onchange={markDirty} />
			{/if}
			<div class="flex items-center gap-2 border-b px-3">
				<label for="wm-subject" class="w-12 shrink-0 text-sm text-muted-foreground">Subject</label>
				<input
					id="wm-subject"
					bind:this={subjectInput}
					bind:value={subject}
					oninput={markDirty}
					maxlength={998}
					class="h-10 min-w-0 flex-1 bg-transparent text-sm outline-none"
					autocomplete="off"
				/>
			</div>
		</div>

		<RichEditor
			class="min-h-0 flex-1"
			content={start.html}
			placeholder="Write your message…"
			bind:editor
			onready={() => {
				if (to.length > 0 && subject.trim()) focusEditor();
			}}
			onchange={(h, t) => {
				html = h;
				text = t;
				markDirty();
			}}
			onfiles={addFiles}
		/>

		{#if uploads.length || forwards.length}
			<ul class="flex max-h-36 shrink-0 flex-wrap gap-2 overflow-y-auto border-t px-4 py-2" aria-label="Attachments">
				{#each forwards as f (`${f.uid}:${f.part}`)}
					<li class="flex max-w-xs items-center gap-2 rounded-md border bg-muted/40 px-2 py-1.5 text-xs" data-testid="wm-compose-attachment">
						<FileText class="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
						<span class="truncate">{f.filename || 'attachment'}</span>
						<span class="shrink-0 text-muted-foreground">{formatBytes(f.size)}</span>
						<button type="button" class="rounded p-0.5 hover:bg-foreground/10" onclick={() => removeForward(f.part, f.uid)} aria-label="Remove {f.filename || 'attachment'}">
							<X class="h-3 w-3" />
						</button>
					</li>
				{/each}
				{#each uploads as u (u.key)}
					<li
						class={cn(
							'flex w-56 flex-col gap-1 rounded-md border px-2 py-1.5 text-xs',
							u.status === 'error' ? 'border-destructive/50 bg-destructive/10' : 'bg-muted/40'
						)}
						data-testid="wm-compose-attachment"
						data-status={u.status}
					>
						<div class="flex items-center gap-2">
							<Paperclip class="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
							<span class="truncate" title={u.name}>{u.name}</span>
							<span class="ml-auto shrink-0 text-muted-foreground">{formatBytes(u.size)}</span>
							<button type="button" class="rounded p-0.5 hover:bg-foreground/10" onclick={() => removeUpload(u.key)} aria-label="Remove {u.name}">
								<X class="h-3 w-3" />
							</button>
						</div>
						{#if u.status === 'uploading'}
							<Progress value={u.progress} max={100} class="h-1" aria-label="Uploading {u.name}" />
						{:else if u.status === 'error' && u.overQuota}
							<span class="flex items-start gap-1 text-destructive" data-testid="wm-attachment-over-quota">
								<CircleAlert class="mt-px h-3 w-3 shrink-0" />
								<span>Mailbox full: delete some messages or empty the Trash, then attach again.</span>
							</span>
						{:else if u.status === 'error'}
							<span class="truncate text-destructive" title={u.error}>{u.error}</span>
						{/if}
					</li>
				{/each}
			</ul>
		{/if}

		<footer class="flex shrink-0 items-center gap-2 border-t px-4 py-2.5">
			<Button onclick={() => void send()} disabled={sending} data-testid="wm-send" aria-keyshortcuts="Control+Enter">
				{#if sending}<Loader2 class="h-4 w-4 animate-spin" />{:else}<Send class="h-4 w-4" />{/if}
				Send
			</Button>
			<!-- A real <label> around the file input: the browser opens the file
			     picker itself. A script click() on a display:none input is ignored
			     by some Safari versions, so the clip did nothing there. -->
			<label
				class={cn(buttonVariants({ variant: 'ghost', size: 'icon' }), 'cursor-pointer focus-within:ring-2 focus-within:ring-ring')}
				title="Attach files"
				data-testid="wm-attach-button"
			>
				<Paperclip class="h-4 w-4" />
				<input
					bind:this={fileInput}
					type="file"
					multiple
					class="sr-only"
					aria-label="Attach files"
					data-testid="wm-attach-input"
					onchange={(e) => {
						addFiles(e.currentTarget.files);
						e.currentTarget.value = '';
					}}
				/>
			</label>
			<span class="hidden text-xs text-muted-foreground sm:inline">Ctrl+Enter to send</span>
			<Button variant="ghost" size="icon" class="ml-auto text-muted-foreground hover:text-destructive" onclick={requestDiscard} aria-label="Discard draft" title="Discard draft" data-testid="wm-discard">
				<Trash2 class="h-4 w-4" />
			</Button>
		</footer>

		{#if dragDepth > 0}
			<div class="pointer-events-none absolute inset-2 z-10 flex flex-col items-center justify-center gap-2 rounded-lg border-2 border-dashed border-primary bg-background/90 text-primary">
				<Upload class="h-8 w-8" />
				<p class="text-sm font-medium">Drop files to attach</p>
			</div>
		{/if}
	</Dialog.Content>
</Dialog.Root>

<AlertDialog.Root bind:open={confirmDiscard}>
	<AlertDialog.Content>
		<AlertDialog.Header>
			<AlertDialog.Title>Discard this draft?</AlertDialog.Title>
			<AlertDialog.Description>The message and its attachments will be thrown away.</AlertDialog.Description>
		</AlertDialog.Header>
		<AlertDialog.Footer>
			<AlertDialog.Cancel>Keep editing</AlertDialog.Cancel>
			<Button
				variant="destructive"
				onclick={() => {
					confirmDiscard = false;
					void discard();
				}}
			>
				Discard
			</Button>
		</AlertDialog.Footer>
	</AlertDialog.Content>
</AlertDialog.Root>

<AlertDialog.Root bind:open={confirmNoSubject}>
	<AlertDialog.Content>
		<AlertDialog.Header>
			<AlertDialog.Title>Send without a subject?</AlertDialog.Title>
			<AlertDialog.Description>Messages without a subject are easy to miss.</AlertDialog.Description>
		</AlertDialog.Header>
		<AlertDialog.Footer>
			<AlertDialog.Cancel
				onclick={() => {
					void tick().then(() => subjectInput?.focus());
				}}>Add a subject</AlertDialog.Cancel
			>
			<Button
				onclick={() => {
					confirmNoSubject = false;
					void send(true);
				}}
			>
				Send anyway
			</Button>
		</AlertDialog.Footer>
	</AlertDialog.Content>
</AlertDialog.Root>
