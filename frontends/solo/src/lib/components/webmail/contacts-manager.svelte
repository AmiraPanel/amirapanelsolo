<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { toast } from 'svelte-sonner';
	import { Download, Loader2, Pencil, Plus, Search, SquarePen, Trash2, Upload, Users } from '@lucide/svelte';
	import * as Dialog from '$lib/components/ui/dialog';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Textarea } from '$lib/components/ui/textarea';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import MailAvatar from './mail-avatar.svelte';
	import ContactsImportDialog from './contacts-import-dialog.svelte';
	import { CONTACTS_EXPORT_URL, webmailApi, type Contact } from '$lib/api/webmail';
	import { isValidEmail } from '$lib/webmail/utils';
	import { useMailStore } from '$lib/webmail/mail-store.svelte';

	const store = useMailStore();

	let contacts = $state<Contact[]>([]);
	let loading = $state(true);
	let error = $state('');
	let search = $state('');

	let editOpen = $state(false);
	let editing = $state<Contact | null>(null);
	let name = $state('');
	let email = $state('');
	let notes = $state('');
	let formError = $state('');
	let saving = $state(false);

	let deleteOpen = $state(false);
	let deleteTarget = $state<Contact | null>(null);
	let importOpen = $state(false);

	let saved = $derived(contacts.filter((c) => c.id));
	let filtered = $derived.by(() => {
		const s = search.trim().toLowerCase();
		const list = s
			? saved.filter((c) => c.email.toLowerCase().includes(s) || (c.name ?? '').toLowerCase().includes(s) || (c.notes ?? '').toLowerCase().includes(s))
			: saved;
		return [...list].sort((a, b) => (a.name || a.email).localeCompare(b.name || b.email));
	});

	async function load(quiet = false) {
		if (!quiet) loading = true;
		error = '';
		try {
			contacts = (await webmailApi.contacts()) ?? [];
		} catch (err) {
			error = err instanceof Error ? err.message : 'Could not load contacts';
		} finally {
			loading = false;
		}
	}

	onMount(() => void load());

	function openEdit(c: Contact | null) {
		editing = c;
		name = c?.name ?? '';
		email = c?.email ?? '';
		notes = c?.notes ?? '';
		formError = '';
		editOpen = true;
	}

	async function save(e: SubmitEvent) {
		e.preventDefault();
		const em = email.trim();
		if (!isValidEmail(em)) {
			formError = 'Enter a valid email address.';
			return;
		}
		saving = true;
		formError = '';
		const body = { name: name.trim(), email: em, notes: notes.trim() || undefined };
		try {
			if (editing?.id) {
				const c = await webmailApi.updateContact(editing.id, body);
				contacts = contacts.map((x) => (x.id === editing!.id ? (c ?? { ...x, ...body, notes: body.notes ?? null }) : x));
				toast.success('Contact updated');
			} else {
				const c = await webmailApi.createContact(body);
				if (c) contacts = [...contacts, c];
				else await load(true);
				toast.success('Contact added');
			}
			editOpen = false;
		} catch (err) {
			formError = err instanceof Error ? err.message : 'Could not save the contact';
		} finally {
			saving = false;
		}
	}

	async function confirmDelete() {
		const c = deleteTarget;
		if (!c?.id) return;
		try {
			await webmailApi.deleteContact(c.id);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not delete the contact');
			throw err;
		}
		contacts = contacts.filter((x) => x.id !== c.id);
		toast.success('Contact deleted');
	}

	function write(c: Contact) {
		store.openCompose({ mode: 'new', to: [{ name: c.name || null, address: c.email }] });
		void goto('/webmail');
	}
</script>

<div class="space-y-4">
	<div class="flex flex-wrap items-center gap-2">
		<div class="relative min-w-[12rem] flex-1">
			<Search class="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
			<Input bind:value={search} placeholder="Search contacts" class="pl-8" aria-label="Search contacts" />
		</div>
		<div class="flex flex-wrap gap-2">
			<Button variant="outline" onclick={() => (importOpen = true)} data-testid="wm-contacts-import"><Upload class="h-4 w-4" /> Import</Button>
			<Button
				variant="outline"
				href={CONTACTS_EXPORT_URL}
				download="contacts.vcf"
				disabled={loading || saved.length === 0}
				title={saved.length === 0 ? 'No contacts to export yet' : 'Download all contacts as a vCard file (.vcf)'}
				data-testid="wm-contacts-export"
			>
				<Download class="h-4 w-4" /> Export
			</Button>
			<Button onclick={() => openEdit(null)} data-testid="wm-add-contact"><Plus class="h-4 w-4" /> Add contact</Button>
		</div>
	</div>

	{#if loading}
		<div class="space-y-2">
			{#each Array(4) as _, i (i)}<Skeleton class="h-14 w-full" />{/each}
		</div>
	{:else if error}
		<EmptyState title="Could not load contacts" description={error}>
			{#snippet actions()}<Button variant="outline" size="sm" onclick={() => load()}>Try again</Button>{/snippet}
		</EmptyState>
	{:else if filtered.length === 0}
		<EmptyState
			icon={Users}
			title={search ? 'No matching contacts' : 'No contacts yet'}
			description={search ? 'Try another name or address.' : 'Contacts make addressing mail faster and let you trust senders’ images. Import them from another address book, or add them one by one.'}
		/>
	{:else}
		<ul class="divide-y rounded-lg border" data-testid="wm-contacts">
			{#each filtered as c (c.id)}
				<li class="flex items-center gap-3 px-3 py-2.5">
					<MailAvatar address={{ name: c.name, address: c.email }} />
					<div class="min-w-0 flex-1">
						<p class="truncate text-sm font-medium">{c.name || c.email}</p>
						<p class="truncate text-xs text-muted-foreground">{c.name ? c.email : ''}{c.notes ? `${c.name ? ' · ' : ''}${c.notes}` : ''}</p>
					</div>
					<Button variant="ghost" size="icon" class="h-8 w-8" onclick={() => write(c)} aria-label="Write to {c.email}" title="Write email">
						<SquarePen class="h-4 w-4" />
					</Button>
					<Button variant="ghost" size="icon" class="h-8 w-8" onclick={() => openEdit(c)} aria-label="Edit {c.email}" title="Edit">
						<Pencil class="h-4 w-4" />
					</Button>
					<Button
						variant="ghost"
						size="icon"
						class="h-8 w-8 text-muted-foreground hover:text-destructive"
						onclick={() => {
							deleteTarget = c;
							deleteOpen = true;
						}}
						aria-label="Delete {c.email}"
						title="Delete"
					>
						<Trash2 class="h-4 w-4" />
					</Button>
				</li>
			{/each}
		</ul>
	{/if}
</div>

<Dialog.Root bind:open={editOpen}>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>{editing ? 'Edit contact' : 'Add contact'}</Dialog.Title>
			<Dialog.Description>Contacts appear as suggestions when you write an email.</Dialog.Description>
		</Dialog.Header>
		<form class="space-y-4" onsubmit={save}>
			<div class="space-y-2">
				<Label for="wm-contact-name">Name</Label>
				<Input id="wm-contact-name" bind:value={name} autocomplete="off" />
			</div>
			<div class="space-y-2">
				<Label for="wm-contact-email">Email address</Label>
				<Input id="wm-contact-email" type="email" bind:value={email} autocomplete="off" required aria-invalid={!!formError} />
			</div>
			<div class="space-y-2">
				<Label for="wm-contact-notes">Notes</Label>
				<Textarea id="wm-contact-notes" bind:value={notes} rows={3} maxlength={1000} />
			</div>
			{#if formError}<p class="text-sm text-destructive" role="alert">{formError}</p>{/if}
			<Dialog.Footer>
				<Button type="button" variant="outline" onclick={() => (editOpen = false)} disabled={saving}>Cancel</Button>
				<Button type="submit" disabled={saving}>
					{#if saving}<Loader2 class="h-4 w-4 animate-spin" />{/if}
					Save
				</Button>
			</Dialog.Footer>
		</form>
	</Dialog.Content>
</Dialog.Root>

<ConfirmDialog
	bind:open={deleteOpen}
	title="Delete contact?"
	description={deleteTarget ? `${deleteTarget.name || deleteTarget.email} will be removed from your contacts.` : ''}
	confirmLabel="Delete"
	onConfirm={confirmDelete}
/>

<ContactsImportDialog bind:open={importOpen} onimported={() => void load(true)} />
