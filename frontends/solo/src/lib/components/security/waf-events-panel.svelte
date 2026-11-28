<script lang="ts">
	import IpAddress from '$lib/components/security/ip-address.svelte';
	/**
	 * Blocked requests explained in plain language, an "Allow this" button
	 * that creates the narrowest per-site WAF exception, and the list of
	 * exceptions. Shared by the admin WAF page and the website owners'
	 * Web Firewall page (the API decides what each one may see).
	 */
	import { onMount, untrack } from 'svelte';
	import { toast } from 'svelte-sonner';
	import type {
		WafEvent,
		WafException,
		WafPreparedException,
		WafSuggestedException
	} from '$lib/types';
	import type { WafApi } from '$lib/api/waf';

	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Checkbox } from '$lib/components/ui/checkbox';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Alert from '$lib/components/ui/alert';
	import {
		ShieldAlert,
		ShieldCheck,
		RefreshCw,
		Trash2,
		CircleHelp,
		TriangleAlert,
		ChevronDown,
		ChevronRight
	} from '@lucide/svelte';

	let {
		wafApi,
		allowAllSites = false,
		reloadNote = 'The web server reloads gracefully; this takes a few seconds.'
	}: {
		wafApi: WafApi;
		/** Admins may add an exception for every website. */
		allowAllSites?: boolean;
		reloadNote?: string;
	} = $props();

	const PER_PAGE = 25;

	let loading = $state(true);
	let events = $state<WafEvent[]>([]);
	let total = $state(0);
	let page = $state(1);
	let domainFilter = $state('');
	let exceptions = $state<WafException[]>([]);
	let expanded = $state<Record<number, boolean>>({});
	let helpOpen = $state(false);

	let totalPages = $derived(Math.max(1, Math.ceil(total / PER_PAGE)));

	async function loadEvents() {
		try {
			const res = await wafApi.events(page, PER_PAGE, domainFilter.trim() || undefined);
			events = res.events;
			total = res.total;
		} catch (err) {
			toast.error('Failed to load firewall events', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	async function loadExceptions() {
		try {
			exceptions = await wafApi.listExceptions();
		} catch (err) {
			toast.error('Failed to load firewall exceptions', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	async function loadAll() {
		loading = true;
		try {
			await Promise.all([loadEvents(), loadExceptions()]);
		} finally {
			loading = false;
		}
	}

	onMount(loadAll);

	function formatDate(d: string): string {
		return new Date(d).toLocaleString();
	}

	function siteOf(ev: WafEvent): string | null {
		return (ev as WafEvent & { site?: string | null }).site ?? ev.domain ?? null;
	}

	// ── Allow dialog ────────────────────────────────────────────────
	let allowOpen = $state(false);
	let allowEvent = $state<WafEvent | null>(null);
	let form = $state({ domain: '', rule_id: '', target: '', path_prefix: '', note: '' });
	let onlyField = $state(true);
	let onlyPath = $state(true);
	let alsoOthers = $state(true);
	let acknowledged = $state(false);
	let preview = $state<WafPreparedException | null>(null);
	let previewError = $state<string | null>(null);
	let previewing = $state(false);
	let saving = $state(false);

	let others = $derived(
		(allowEvent?.suggested_exceptions ?? []).filter(
			(s) =>
				!(
					s.rule_id === allowEvent?.suggested_exception?.rule_id &&
					s.target === allowEvent?.suggested_exception?.target
				)
		)
	);

	function openAllow(ev: WafEvent) {
		const s = ev.suggested_exception;
		if (!s) return;
		allowEvent = ev;
		form = {
			domain: s.domain ?? siteOf(ev) ?? '',
			rule_id: s.rule_id,
			target: s.target ?? '',
			path_prefix: s.path_prefix ?? '',
			note: `Allowed from the firewall event of ${formatDate(ev.created_at)} (${ev.http_method ?? ''} ${
				(ev.request_uri ?? '').split('?')[0]
			})`.slice(0, 500)
		};
		onlyField = !!s.target;
		onlyPath = !!s.path_prefix;
		alsoOthers = true;
		acknowledged = false;
		preview = null;
		previewError = null;
		allowOpen = true;
		void refreshPreview();
	}

	// Ticking "only this field / only these pages" changes the rule: show it.
	$effect(() => {
		void onlyField;
		void onlyPath;
		if (untrack(() => allowOpen)) untrack(() => void refreshPreview());
	});

	function request(s?: WafSuggestedException) {
		if (s) {
			return {
				domain: s.domain ?? (form.domain.trim() || null),
				rule_id: s.rule_id,
				target: onlyField ? s.target : null,
				path_prefix: onlyPath ? s.path_prefix : null,
				note: form.note
			};
		}
		return {
			domain: form.domain.trim() || null,
			rule_id: form.rule_id.trim(),
			target: onlyField && form.target.trim() ? form.target.trim() : null,
			path_prefix: onlyPath && form.path_prefix.trim() ? form.path_prefix.trim() : null,
			note: form.note
		};
	}

	async function refreshPreview() {
		previewing = true;
		previewError = null;
		try {
			preview = await wafApi.previewException(request());
		} catch (err) {
			preview = null;
			previewError = err instanceof Error ? err.message : 'The exception is not valid';
		} finally {
			previewing = false;
		}
	}

	async function saveAllow() {
		saving = true;
		try {
			await wafApi.createException(request());
			let extra = 0;
			if (alsoOthers) {
				for (const s of others) {
					try {
						await wafApi.createException(request(s));
						extra++;
					} catch (err) {
						toast.error(`Rule ${s.rule_id} on ${s.target ?? 'the page'} was not allowed`, {
							description: err instanceof Error ? err.message : 'Unknown error'
						});
					}
				}
			}
			toast.success(extra ? `Allowed (${extra + 1} exceptions)` : 'Allowed', {
				description: 'Ask the visitor to try again. ' + reloadNote
			});
			allowOpen = false;
			await loadExceptions();
		} catch (err) {
			toast.error('The exception was not added', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			saving = false;
		}
	}

	// ── Delete ──────────────────────────────────────────────────────
	let deleteOpen = $state(false);
	let deleting = $state<WafException | null>(null);

	function askDelete(ex: WafException) {
		deleting = ex;
		deleteOpen = true;
	}

	async function confirmDelete() {
		if (!deleting) return;
		try {
			await wafApi.deleteException(deleting.id);
			toast.success('Exception removed', { description: 'The rule protects those pages again.' });
			await loadExceptions();
		} catch (err) {
			toast.error('Failed to remove the exception', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
			throw err;
		}
	}
</script>

<div class="space-y-6">
	<!-- Help -->
	<Card.Root>
		<Card.Header class="pb-3">
			<button
				type="button"
				class="flex w-full items-center justify-between text-left"
				onclick={() => (helpOpen = !helpOpen)}
				aria-expanded={helpOpen}
			>
				<Card.Title class="flex items-center gap-2 text-base">
					<CircleHelp class="h-4 w-4" />
					A visitor got “403 Forbidden”? How to find and allow it
				</Card.Title>
				{#if helpOpen}<ChevronDown class="h-4 w-4" />{:else}<ChevronRight class="h-4 w-4" />{/if}
			</button>
		</Card.Header>
		{#if helpOpen}
			<Card.Content class="space-y-3 text-sm text-muted-foreground">
				<p>
					<strong class="text-foreground">What it looks like.</strong> When the firewall blocks a request, the
					visitor sees a plain “403 Forbidden” page instead of your site, or — in an app — a form or button
					that fails with error 403 (shown in the browser's developer tools, Network tab).
				</p>
				<p>
					<strong class="text-foreground">How to find it.</strong> Ask when it happened and what they were
					doing (the page or form), and if possible their IP address (they can look it up on any “what is my
					IP” site). Find the event below with the same time, page and IP. Each event says in plain words
					what the firewall thought it saw.
				</p>
				<p>
					<strong class="text-foreground">How to allow it.</strong> Click <em>Allow this</em>. The panel
					suggests the narrowest exception: one rule, one field, on that page of that website — everything
					else stays protected. Events marked <em>Looks like an attack</em> are real attacks (scanners,
					SQL injection, file probing); leave those blocked.
				</p>
			</Card.Content>
		{/if}
	</Card.Root>

	<!-- Events -->
	<Card.Root>
		<Card.Header>
			<div class="flex flex-wrap items-start justify-between gap-3">
				<div class="space-y-1">
					<Card.Title>Blocked requests</Card.Title>
					<Card.Description>
						Requests the firewall refused, newest first, with what it thought it saw.
					</Card.Description>
				</div>
				<div class="flex items-center gap-2">
					<Input
						aria-label="Filter by website"
						placeholder="Filter by website"
						class="w-48"
						bind:value={domainFilter}
						onkeydown={(e) => {
							if (e.key === 'Enter') {
								page = 1;
								loadEvents();
							}
						}}
					/>
					<Button variant="outline" onclick={() => { page = 1; loadAll(); }} disabled={loading}>
						<RefreshCw class="mr-2 h-4 w-4" />
						Refresh
					</Button>
				</div>
			</div>
		</Card.Header>
		<Card.Content>
			{#if loading}
				<Skeleton class="h-48 w-full" />
			{:else if events.length === 0}
				<EmptyState
					icon={ShieldAlert}
					title="No blocked requests"
					description="Nothing has been blocked recently."
				/>
			{:else}
				<div class="space-y-3">
					{#each events as ev (ev.id)}
						<div class="rounded-md border p-3 space-y-2">
							<div class="flex flex-wrap items-center gap-2 text-sm">
								<span class="text-muted-foreground whitespace-nowrap">{formatDate(ev.created_at)}</span>
								<Badge variant="secondary" class="font-mono">{ev.http_method ?? '?'}</Badge>
								<span class="font-medium">{siteOf(ev) ?? '--'}</span>
								<span
									class="max-w-[420px] truncate font-mono text-xs text-muted-foreground"
									title={ev.request_uri ?? ''}>{ev.request_uri ?? ''}</span
								>
								<span class="text-xs text-muted-foreground">IP {#if ev.client_ip}<IpAddress ip={ev.client_ip} />{:else}--{/if}</span>
								{#if ev.likely_attack}
									<Badge class="bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/20">
										<TriangleAlert class="mr-1 h-3 w-3" /> Looks like an attack
									</Badge>
								{:else if ev.waf_rule}
									<Badge class="bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-500/20">
										Possible false alarm
									</Badge>
								{/if}
							</div>
							<p class="text-sm">{ev.explanation ?? ev.message ?? ''}</p>
							{#if ev.likely_attack && ev.attack_reasons?.length}
								<p class="text-xs text-red-700 dark:text-red-400">Why: {ev.attack_reasons.join('; ')}</p>
							{/if}
							<div class="flex flex-wrap items-center gap-2">
								{#each ev.rules ?? [] as r, i (i)}
									<Badge variant="outline" class="font-mono text-xs" title={r.msg ?? ''}>
										{r.id}{r.variable ? ` · ${r.variable}` : ''}
									</Badge>
								{/each}
								<div class="ml-auto flex gap-2">
									<Button
										variant="ghost"
										size="sm"
										onclick={() => (expanded[ev.id] = !expanded[ev.id])}
									>
										{expanded[ev.id] ? 'Hide details' : 'Details'}
									</Button>
									{#if ev.waf_rule && ev.suggested_exception}
										<Button
											size="sm"
											variant={ev.likely_attack ? 'outline' : 'default'}
											onclick={() => openAllow(ev)}
										>
											<ShieldCheck class="mr-1 h-4 w-4" /> Allow this
										</Button>
									{/if}
								</div>
							</div>
							{#if expanded[ev.id]}
								<div class="rounded-md bg-muted/50 p-2 text-xs space-y-1">
									{#each ev.rules ?? [] as r, i (i)}
										<div>
											<span class="font-mono">{r.id}</span>
											{r.msg ?? ''}
											{#if r.variable}— <span class="font-mono">{r.variable}</span>{/if}
											{#if r.data}: <span class="font-mono break-all">{r.data}</span>{/if}
										</div>
									{/each}
									{#if !(ev.rules ?? []).length}
										<div>{ev.message ?? ''} {ev.matched_data ?? ''}</div>
									{/if}
								</div>
							{/if}
						</div>
					{/each}
				</div>
				{#if totalPages > 1}
					<div class="mt-4 flex items-center justify-center gap-2">
						<Button variant="outline" size="sm" disabled={page <= 1} onclick={() => { page--; loadEvents(); }}>
							Previous
						</Button>
						<span class="text-sm text-muted-foreground">Page {page} of {totalPages}</span>
						<Button
							variant="outline"
							size="sm"
							disabled={page >= totalPages}
							onclick={() => { page++; loadEvents(); }}
						>
							Next
						</Button>
					</div>
				{/if}
			{/if}
		</Card.Content>
	</Card.Root>

	<!-- Exceptions -->
	<Card.Root>
		<Card.Header>
			<Card.Title>Firewall exceptions</Card.Title>
			<Card.Description>
				Places where one firewall rule is told to ignore one field (or a whole page). Remove one to protect
				that page again.
			</Card.Description>
		</Card.Header>
		<Card.Content>
			{#if exceptions.length === 0}
				<p class="text-sm text-muted-foreground">No exceptions.</p>
			{:else}
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Website</Table.Head>
								<Table.Head>Rule</Table.Head>
								<Table.Head>Field</Table.Head>
								<Table.Head>Pages</Table.Head>
								<Table.Head>Note</Table.Head>
								<Table.Head>Added</Table.Head>
								<Table.Head class="w-12"></Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each exceptions as ex (ex.id)}
								<Table.Row>
									<Table.Cell class="text-sm">{ex.domain ?? 'Every website'}</Table.Cell>
									<Table.Cell class="font-mono text-sm">{ex.rule_id}</Table.Cell>
									<Table.Cell class="font-mono text-xs">{ex.target ?? 'whole request'}</Table.Cell>
									<Table.Cell class="font-mono text-xs">{ex.path_prefix ? `${ex.path_prefix}…` : 'all pages'}</Table.Cell>
									<Table.Cell class="max-w-[260px] truncate text-xs text-muted-foreground" title={ex.note}>
										{ex.note}
									</Table.Cell>
									<Table.Cell class="text-xs text-muted-foreground whitespace-nowrap">
										{formatDate(ex.created_at)}
									</Table.Cell>
									<Table.Cell>
										<Button variant="ghost" size="icon" onclick={() => askDelete(ex)} aria-label="Remove exception">
											<Trash2 class="h-4 w-4" />
										</Button>
									</Table.Cell>
								</Table.Row>
							{/each}
						</Table.Body>
					</Table.Root>
				</div>
			{/if}
		</Card.Content>
	</Card.Root>
</div>

<Dialog.Root bind:open={allowOpen}>
	<Dialog.Content class="sm:max-w-[620px]">
		<Dialog.Header>
			<Dialog.Title>Allow this request</Dialog.Title>
			<Dialog.Description>
				{allowEvent?.explanation ?? ''}
			</Dialog.Description>
		</Dialog.Header>

		{#if allowEvent?.likely_attack}
			<Alert.Root variant="destructive">
				<TriangleAlert class="h-4 w-4" />
				<Alert.Title>This looks like a real attack</Alert.Title>
				<Alert.Description>
					{(allowEvent.attack_reasons ?? []).join('; ')}. Only allow it if you are sure the request came from
					you or a real visitor doing something normal on your site.
				</Alert.Description>
			</Alert.Root>
		{/if}

		<div class="space-y-4">
			<div class="grid gap-3 sm:grid-cols-2">
				<div class="space-y-1">
					<Label for="waf-ex-domain">Website</Label>
					<Input
						id="waf-ex-domain"
						bind:value={form.domain}
						placeholder={allowAllSites ? 'empty = every website' : 'example.com'}
						onchange={refreshPreview}
					/>
				</div>
				<div class="space-y-1">
					<Label for="waf-ex-rule">Firewall rule</Label>
					<Input id="waf-ex-rule" bind:value={form.rule_id} class="font-mono" onchange={refreshPreview} />
				</div>
			</div>

			<div class="space-y-1">
				<div class="flex items-center gap-2">
					<Checkbox id="waf-ex-only-field" bind:checked={onlyField} />
					<Label for="waf-ex-only-field">Only this field</Label>
				</div>
				<Input
					aria-label="Field"
					bind:value={form.target}
					class="font-mono"
					disabled={!onlyField}
					placeholder="ARGS:password"
					onchange={refreshPreview}
				/>
				{#if !onlyField}
					<p class="text-xs text-amber-700 dark:text-amber-400">
						The rule will not check anything on these pages.
					</p>
				{/if}
			</div>

			<div class="space-y-1">
				<div class="flex items-center gap-2">
					<Checkbox id="waf-ex-only-path" bind:checked={onlyPath} />
					<Label for="waf-ex-only-path">Only pages whose address starts with</Label>
				</div>
				<Input
					aria-label="Page path"
					bind:value={form.path_prefix}
					class="font-mono"
					disabled={!onlyPath}
					placeholder="/api/law"
					onchange={refreshPreview}
				/>
			</div>

			<div class="space-y-1">
				<Label for="waf-ex-note">Note</Label>
				<Input id="waf-ex-note" bind:value={form.note} maxlength={500} />
			</div>

			{#if others.length > 0}
				<div class="flex items-start gap-2 rounded-md border p-2 text-sm">
					<Checkbox id="waf-ex-others" bind:checked={alsoOthers} />
					<Label for="waf-ex-others" class="font-normal leading-snug">
						This request also tripped {others.length} more rule/field
						{others.length === 1 ? 'combination' : 'combinations'}
						({others.map((o) => `${o.rule_id}${o.target ? ` · ${o.target}` : ''}`).join(', ')}). Allow
						{others.length === 1 ? 'it' : 'them'} the same way, otherwise the request stays blocked.
					</Label>
				</div>
			{/if}

			<div class="space-y-1">
				<p class="text-xs font-medium">Rule that will be written</p>
				{#if previewing}
					<Skeleton class="h-12 w-full" />
				{:else if previewError}
					<p class="text-sm text-destructive">{previewError}</p>
				{:else if preview}
					<p class="text-sm">{preview.summary}</p>
					<pre class="max-h-40 overflow-auto rounded-md bg-muted p-2 text-xs whitespace-pre-wrap break-all">{preview.rule_text}</pre>
				{/if}
			</div>

			{#if allowEvent?.likely_attack}
				<div class="flex items-center gap-2">
					<Checkbox id="waf-ex-ack" bind:checked={acknowledged} />
					<Label for="waf-ex-ack">I am sure this was not an attack</Label>
				</div>
			{/if}
		</div>

		<Dialog.Footer>
			<Button variant="outline" onclick={() => (allowOpen = false)} disabled={saving}>Cancel</Button>
			<Button
				onclick={saveAllow}
				disabled={saving || !preview || previewing || (!!allowEvent?.likely_attack && !acknowledged)}
				variant={allowEvent?.likely_attack ? 'destructive' : 'default'}
			>
				{saving ? 'Allowing…' : 'Allow'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<ConfirmDialog
	bind:open={deleteOpen}
	title="Remove this exception?"
	description={deleting
		? `Rule ${deleting.rule_id} will check ${deleting.target ?? 'the whole request'} again on ${deleting.domain ?? 'every website'}${deleting.path_prefix ? ` (pages starting with ${deleting.path_prefix})` : ''}. Requests it blocked before will get 403 again.`
		: ''}
	confirmLabel="Remove"
	onConfirm={confirmDelete}
/>
