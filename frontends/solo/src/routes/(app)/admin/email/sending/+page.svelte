<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		Gauge,
		RefreshCw,
		Send,
		Trash2,
		Pause,
		Play,
		Plus,
		AlertTriangle,
		Save
	} from '@lucide/svelte';
	import {
		emailAdminApi,
		type SendingStatus,
		type SendingSettings,
		type SendingLimit,
		type HeldSender
	} from '$lib/api/email-admin';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Switch } from '$lib/components/ui/switch';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';

	let loading = $state(true);
	let status = $state<SendingStatus | null>(null);
	let form = $state<SendingSettings>({
		enabled: true,
		mailbox_hour: 200,
		mailbox_day: 1000,
		server_hour: 500,
		server_day: 3000,
		auto_pause: true
	});
	let saving = $state(false);

	// Override dialog
	let limitOpen = $state(false);
	let limitEmail = $state('');
	let limitHour = $state('');
	let limitDay = $state('');
	let limitEditing = $state(false);

	// Confirmations
	let deleteHeldFor = $state<HeldSender | null>(null);
	let deleteHeldOpen = $state(false);
	let pauseFor = $state('');
	let pauseOpen = $state(false);

	onMount(load);

	async function load() {
		try {
			status = await emailAdminApi.getSending();
			form = { ...status.settings };
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load sending limits');
		} finally {
			loading = false;
		}
	}

	function limitText(v: number | null, def: number): string {
		const n = v ?? def;
		return n < 0 ? 'unlimited' : String(n);
	}

	async function saveSettings() {
		saving = true;
		try {
			const saved = await emailAdminApi.saveSendingSettings({
				...form,
				mailbox_hour: Number(form.mailbox_hour),
				mailbox_day: Number(form.mailbox_day),
				server_hour: Number(form.server_hour),
				server_day: Number(form.server_day)
			});
			form = { ...saved };
			if (status) status.settings = saved;
			toast.success('Sending limits saved');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to save');
		} finally {
			saving = false;
		}
	}

	function openLimit(row?: SendingLimit) {
		limitEditing = !!row;
		limitEmail = row?.email ?? '';
		limitHour = row?.per_hour == null ? '' : String(row.per_hour);
		limitDay = row?.per_day == null ? '' : String(row.per_day);
		limitOpen = true;
	}

	function parseLimit(v: string): number | null {
		const t = v.trim();
		if (t === '') return null;
		const n = Number(t);
		return Number.isInteger(n) ? n : null;
	}

	async function saveLimit() {
		const existing = status?.overrides.find((o) => o.email === limitEmail.trim().toLowerCase());
		try {
			await emailAdminApi.setSendingLimit({
				email: limitEmail.trim(),
				per_hour: parseLimit(limitHour),
				per_day: parseLimit(limitDay),
				paused: existing?.paused ?? false,
				reason: existing?.reason ?? null
			});
			toast.success('Limit saved');
			limitOpen = false;
			await load();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to save the limit');
		}
	}

	async function removeLimit(email: string) {
		try {
			await emailAdminApi.removeSendingLimit(email);
			toast.success(`${email} uses the defaults again`);
			await load();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to remove the limit');
		}
	}

	async function setPaused(email: string, paused: boolean) {
		try {
			await emailAdminApi.setSendingPaused(email, paused);
			toast.success(paused ? `${email} is paused: everything it sends is held` : `${email} can send again`);
			pauseOpen = false;
			await load();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed');
		}
	}

	async function held(sender: string, action: 'release' | 'delete') {
		try {
			const r = await emailAdminApi.actOnHeld(sender, action);
			toast.success(
				action === 'release'
					? `${r.messages} message(s) from ${sender} released`
					: `${r.messages} message(s) from ${sender} deleted`
			);
			deleteHeldOpen = false;
			await load();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed');
		}
	}

	function isPaused(email: string): boolean {
		return status?.overrides.some((o) => o.email === email && o.paused) ?? false;
	}

	function fmt(ts: string): string {
		if (!ts) return '-';
		const d = new Date(/^\d+$/.test(ts) ? Number(ts) * 1000 : ts);
		return Number.isNaN(d.getTime()) ? ts : d.toLocaleString();
	}
</script>

<svelte:head>
	<title>Sending Limits - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Sending Limits"
		description="Recipients per hour and per day for each mailbox and for the whole server. Mail over a limit is held, not sent — a hacked mailbox cannot send thousands of spam messages."
	>
		{#snippet actions()}
			<Button variant="outline" size="sm" onclick={load}>
				<RefreshCw class="mr-1.5 h-3.5 w-3.5" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	{#if loading}
		<Skeleton class="h-64 w-full" />
	{:else if status}
		{#if !status.plugin_installed}
			<Card.Root class="border-amber-500/50">
				<Card.Content class="flex items-start gap-3 text-sm">
					<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
					<p>
						The Rspamd sending-limits plugin is not installed on this server yet, so nothing is held.
						Run the panel upgrade (it installs <code>/etc/rspamd/amira</code> and the plugin).
					</p>
				</Card.Content>
			</Card.Root>
		{/if}

		<!-- Held mail -->
		<Card.Root>
			<Card.Header>
				<Card.Title>Mail on hold</Card.Title>
				<Card.Description>
					Messages a sender tried to send over its limit (or while paused). Release sends them now; Delete
					removes them for good.
				</Card.Description>
			</Card.Header>
			<Card.Content>
				{#if status.held.length === 0}
					<EmptyState icon={Send} title="Nothing on hold" description="No sender is over its limit." />
				{:else}
					<div class="overflow-x-auto rounded-md border">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Sender</Table.Head>
									<Table.Head>Messages</Table.Head>
									<Table.Head>Recipients</Table.Head>
									<Table.Head>Oldest</Table.Head>
									<Table.Head>Sample recipients</Table.Head>
									<Table.Head class="text-right">Actions</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each status.held as h (h.sender)}
									<Table.Row>
										<Table.Cell class="text-sm">
											{h.sender || '<>'}
											{#if isPaused(h.sender)}<Badge variant="destructive" class="ml-2">paused</Badge>{/if}
										</Table.Cell>
										<Table.Cell>{h.messages}</Table.Cell>
										<Table.Cell>{h.recipients}</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground">{fmt(h.oldest)}</Table.Cell>
										<Table.Cell class="max-w-xs truncate text-sm text-muted-foreground">
											{h.sample_recipients.join(', ')}
										</Table.Cell>
										<Table.Cell class="space-x-1 text-right whitespace-nowrap">
											<Button variant="outline" size="sm" onclick={() => held(h.sender, 'release')}>
												<Send class="mr-1 h-3.5 w-3.5" />Release
											</Button>
											<Button
												variant="destructive"
												size="sm"
												onclick={() => {
													deleteHeldFor = h;
													deleteHeldOpen = true;
												}}
											>
												<Trash2 class="mr-1 h-3.5 w-3.5" />Delete
											</Button>
											{#if h.mailbox && !isPaused(h.sender)}
												<Button
													variant="ghost"
													size="sm"
													onclick={() => {
														pauseFor = h.sender;
														pauseOpen = true;
													}}
												>
													<Pause class="mr-1 h-3.5 w-3.5" />Pause
												</Button>
											{/if}
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
				{/if}
			</Card.Content>
		</Card.Root>

		<!-- Defaults -->
		<Card.Root>
			<Card.Header>
				<Card.Title class="flex items-center gap-2"><Gauge class="h-4 w-4" />Limits</Card.Title>
				<Card.Description>
					Recipients, not messages: one message to 10 people counts 10. -1 = unlimited. Email Marketing
					campaigns and panel notifications are not counted.
				</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-4">
				<div class="flex items-center gap-2">
					<Switch id="limits-enabled" checked={form.enabled} onCheckedChange={(v) => (form.enabled = v)} />
					<Label for="limits-enabled">Sending limits on</Label>
				</div>
				<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
					<div class="space-y-1.5">
						<Label for="mb-hour">Each mailbox, per hour</Label>
						<Input id="mb-hour" type="number" min="-1" bind:value={form.mailbox_hour} />
					</div>
					<div class="space-y-1.5">
						<Label for="mb-day">Each mailbox, per day</Label>
						<Input id="mb-day" type="number" min="-1" bind:value={form.mailbox_day} />
					</div>
					<div class="space-y-1.5">
						<Label for="sv-hour">Whole server, per hour</Label>
						<Input id="sv-hour" type="number" min="-1" bind:value={form.server_hour} />
					</div>
					<div class="space-y-1.5">
						<Label for="sv-day">Whole server, per day</Label>
						<Input id="sv-day" type="number" min="-1" bind:value={form.server_day} />
					</div>
				</div>
				<div class="flex items-center gap-2">
					<Switch id="auto-pause" checked={form.auto_pause} onCheckedChange={(v) => (form.auto_pause = v)} />
					<Label for="auto-pause">
						Pause a mailbox that tries to send about twice its hourly limit (probably hacked)
					</Label>
				</div>
				<Button onclick={saveSettings} disabled={saving}>
					<Save class="mr-1.5 h-4 w-4" />{saving ? 'Saving…' : 'Save limits'}
				</Button>
			</Card.Content>
		</Card.Root>

		<!-- Overrides -->
		<Card.Root>
			<Card.Header class="flex flex-row items-start justify-between gap-4">
				<div>
					<Card.Title>Per-mailbox limits and paused senders</Card.Title>
					<Card.Description>A mailbox that needs more (a newsletter sender), or one that is paused.</Card.Description>
				</div>
				<Button size="sm" onclick={() => openLimit()}><Plus class="mr-1 h-4 w-4" />Add</Button>
			</Card.Header>
			<Card.Content>
				{#if status.overrides.length === 0}
					<p class="text-sm text-muted-foreground">Every mailbox uses the limits above.</p>
				{:else}
					<div class="overflow-x-auto rounded-md border">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Mailbox</Table.Head>
									<Table.Head>Per hour</Table.Head>
									<Table.Head>Per day</Table.Head>
									<Table.Head>Status</Table.Head>
									<Table.Head class="text-right">Actions</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each status.overrides as o (o.email)}
									<Table.Row>
										<Table.Cell class="text-sm">{o.email}</Table.Cell>
										<Table.Cell>{limitText(o.per_hour, status.settings.mailbox_hour)}</Table.Cell>
										<Table.Cell>{limitText(o.per_day, status.settings.mailbox_day)}</Table.Cell>
										<Table.Cell>
											{#if o.paused}
												<Badge variant="destructive">paused</Badge>
												{#if o.reason}<div class="mt-1 text-xs text-muted-foreground">{o.reason}</div>{/if}
											{:else}
												<Badge variant="outline">sending</Badge>
											{/if}
										</Table.Cell>
										<Table.Cell class="space-x-1 text-right whitespace-nowrap">
											{#if o.paused}
												<Button variant="outline" size="sm" onclick={() => setPaused(o.email, false)}>
													<Play class="mr-1 h-3.5 w-3.5" />Resume
												</Button>
											{:else}
												<Button
													variant="ghost"
													size="sm"
													onclick={() => {
														pauseFor = o.email;
														pauseOpen = true;
													}}
												>
													<Pause class="mr-1 h-3.5 w-3.5" />Pause
												</Button>
											{/if}
											<Button variant="ghost" size="sm" onclick={() => openLimit(o)}>Edit</Button>
											<Button
												variant="ghost"
												size="icon"
												class="text-destructive"
												onclick={() => removeLimit(o.email)}
												aria-label="Back to the defaults"
											>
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

		<!-- Top senders -->
		<div class="grid gap-6 lg:grid-cols-2">
			{#each [{ title: 'Top senders, last hour', rows: status.top_senders_1h }, { title: 'Top senders, last 24 hours', rows: status.top_senders_24h }] as block (block.title)}
				<Card.Root>
					<Card.Header><Card.Title>{block.title}</Card.Title></Card.Header>
					<Card.Content>
						{#if block.rows.length === 0}
							<p class="text-sm text-muted-foreground">No outgoing mail.</p>
						{:else}
							<Table.Root>
								<Table.Header>
									<Table.Row>
										<Table.Head>Sender</Table.Head>
										<Table.Head>Sent</Table.Head>
										<Table.Head>Bounced</Table.Head>
										<Table.Head>Deferred</Table.Head>
									</Table.Row>
								</Table.Header>
								<Table.Body>
									{#each block.rows as r (r.sender)}
										<Table.Row>
											<Table.Cell class="text-sm">{r.sender || '<>'}</Table.Cell>
											<Table.Cell>{r.sent}</Table.Cell>
											<Table.Cell class={r.bounced > 0 ? 'text-destructive' : ''}>{r.bounced}</Table.Cell>
											<Table.Cell>{r.deferred}</Table.Cell>
										</Table.Row>
									{/each}
								</Table.Body>
							</Table.Root>
						{/if}
					</Card.Content>
				</Card.Root>
			{/each}
		</div>
	{/if}
</div>

<Dialog.Root bind:open={limitOpen}>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>{limitEditing ? 'Edit limit' : 'Limit for one mailbox'}</Dialog.Title>
			<Dialog.Description>Leave a field empty for the default; -1 = unlimited.</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-3">
			<div class="space-y-1.5">
				<Label for="limit-email">Mailbox</Label>
				<Input id="limit-email" bind:value={limitEmail} placeholder="news@example.com" disabled={limitEditing} />
			</div>
			<div class="grid grid-cols-2 gap-3">
				<div class="space-y-1.5">
					<Label for="limit-hour">Per hour</Label>
					<Input id="limit-hour" type="number" min="-1" bind:value={limitHour} placeholder={String(form.mailbox_hour)} />
				</div>
				<div class="space-y-1.5">
					<Label for="limit-day">Per day</Label>
					<Input id="limit-day" type="number" min="-1" bind:value={limitDay} placeholder={String(form.mailbox_day)} />
				</div>
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (limitOpen = false)}>Cancel</Button>
			<Button onclick={saveLimit} disabled={!limitEmail.trim()}>Save</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<ConfirmDialog
	bind:open={deleteHeldOpen}
	title="Delete held mail"
	description={deleteHeldFor
		? `Delete ${deleteHeldFor.messages} held message(s) from ${deleteHeldFor.sender} for good? They are never delivered.`
		: ''}
	confirmLabel="Delete"
	onConfirm={async () => {
		if (deleteHeldFor) await held(deleteHeldFor.sender, 'delete');
	}}
/>

<ConfirmDialog
	bind:open={pauseOpen}
	title="Pause sending"
	description={`Everything ${pauseFor} sends will be held until you resume it. Change its password too if it may be hacked.`}
	confirmLabel="Pause"
	onConfirm={() => setPaused(pauseFor, true)}
/>
