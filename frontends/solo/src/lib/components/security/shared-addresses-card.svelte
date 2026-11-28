<script lang="ts">
	// Shared addresses (admin): offices, schools, hotels and mobile networks
	// put many people behind one public address. fail2ban used to ban the
	// whole address for one device's failed logins. The panel now trusts an
	// address with successful logins by several mailboxes: unknown usernames
	// only notify the admin, wrong passwords lock just that mailbox for that
	// address, guessing several mailboxes is banned as before
	// (services::mail_shared_ip; ported from Amira Pro).
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { AlertTriangle, Bell, Building2, Loader2, LockOpen, RefreshCw, Save } from '@lucide/svelte';
	import {
		emailAdminApi as emailApi,
		type MailSharedAddress,
		type MailSharedSettings,
		type MailSharedStatus
	} from '$lib/api/email-admin';
	import { cn } from '$lib/utils';
	import { relativeTime } from '$lib/utils/format';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Switch } from '$lib/components/ui/switch';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';

	function errMsg(err: unknown, fallback: string): string {
		return err instanceof Error && err.message ? err.message : fallback;
	}
	const fmtNum = (n: number) => n.toLocaleString();
	const formatDateTime = (ts: string) => new Date(ts).toLocaleString();

	let status = $state<MailSharedStatus | null>(null);
	let loading = $state(true);
	let loadError = $state<string | null>(null);
	let showAll = $state(false);

	async function load() {
		loading = true;
		try {
			const s = await emailApi.getSharedAddresses();
			status = s;
			if (!dirty) setForm(s.settings);
			loadError = null;
		} catch (err) {
			loadError = errMsg(err, 'Failed to load shared addresses');
		} finally {
			loading = false;
		}
	}
	onMount(load);

	const DECISION: Record<MailSharedAddress['decision'], { label: string; cls: string; text: string }> = {
		shared: {
			label: 'Shared — not banned',
			cls: 'border-emerald-500/40 text-emerald-700 dark:text-emerald-400',
			text: 'Trusted: one device’s failed logins do not ban everyone here.'
		},
		spraying: {
			label: 'Guessing — banned',
			cls: 'border-red-500/40 text-red-700 dark:text-red-400',
			text: 'Wrong passwords for several mailboxes: banned as usual.'
		},
		not_shared: {
			label: 'Not shared',
			cls: 'text-muted-foreground',
			text: 'Too few successful logins or mailboxes: fail2ban as usual.'
		}
	};

	let addresses = $derived(
		(status?.addresses ?? []).filter((a) => showAll || a.decision !== 'not_shared')
	);
	let fileStale = $derived.by(() => {
		if (!status?.settings.enabled) return false;
		if (!status.state_file_updated) return true;
		return Date.now() - new Date(status.state_file_updated).getTime() > 15 * 60 * 1000;
	});

	function failuresText(a: MailSharedAddress): string {
		const parts: string[] = [];
		for (const [u, n] of Object.entries(a.detail.unknown ?? {})) parts.push(`${u} (not a mailbox) ×${n}`);
		for (const [u, n] of Object.entries(a.detail.wrong ?? {})) parts.push(`${u} (wrong password) ×${n}`);
		return parts.join(', ');
	}

	// ── Unlock ─────────────────────────────────────────────────────────
	let unlocking = $state<string | null>(null);
	async function unlock(email: string, ip: string) {
		unlocking = `${email}|${ip}`;
		try {
			await emailApi.unlockMailboxAddress(email, ip);
			toast.success(`${email} can sign in from ${ip} again`);
			await load();
		} catch (err) {
			toast.error(errMsg(err, 'Failed to unlock'));
		} finally {
			unlocking = null;
		}
	}

	// ── Settings ───────────────────────────────────────────────────────
	let fEnabled = $state(true);
	let fLogins = $state<number | string>(3);
	let fMailboxes = $state<number | string>(2);
	let fWindow = $state<number | string>(6);
	let fFailures = $state<number | string>(5);
	let fLockHours = $state<number | string>(24);
	let saving = $state(false);

	function setForm(s: MailSharedSettings) {
		fEnabled = s.enabled;
		fLogins = s.logins;
		fMailboxes = s.mailboxes;
		fWindow = s.window_hours;
		fFailures = s.failures;
		fLockHours = s.lock_hours;
	}

	let dirty = $derived(
		!!status &&
			(fEnabled !== status.settings.enabled ||
				Number(fLogins) !== status.settings.logins ||
				Number(fMailboxes) !== status.settings.mailboxes ||
				Number(fWindow) !== status.settings.window_hours ||
				Number(fFailures) !== status.settings.failures ||
				Number(fLockHours) !== status.settings.lock_hours)
	);

	let formError = $derived.by(() => {
		const ok = (v: number | string, lo: number, hi: number) => {
			const n = Number(v);
			return String(v).trim() !== '' && Number.isInteger(n) && n >= lo && n <= hi;
		};
		if (!ok(fLogins, 1, 1000)) return 'Successful logins must be 1–1,000.';
		if (!ok(fMailboxes, 1, 100)) return 'Mailboxes must be 1–100.';
		if (!ok(fWindow, 1, 72)) return 'Window must be 1–72 hours.';
		if (!ok(fFailures, 2, 100)) return 'Failures must be 2–100.';
		if (!ok(fLockHours, 1, 720)) return 'Lock time must be 1–720 hours.';
		return null;
	});

	async function save() {
		if (formError) return;
		saving = true;
		try {
			const saved = await emailApi.saveSharedAddressSettings({
				enabled: fEnabled,
				logins: Number(fLogins),
				mailboxes: Number(fMailboxes),
				window_hours: Number(fWindow),
				failures: Number(fFailures),
				lock_hours: Number(fLockHours)
			});
			if (status) status.settings = saved;
			setForm(saved);
			toast.success('Shared address settings saved');
		} catch (err) {
			toast.error(errMsg(err, 'Failed to save settings'));
		} finally {
			saving = false;
		}
	}
</script>

<Card.Root data-testid="mail-shared-addresses">
	<Card.Header>
		<div class="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
			<div>
				<Card.Title class="flex items-center gap-2"><Building2 class="h-4 w-4" />Shared addresses</Card.Title>
				<Card.Description>
					Offices, schools, hotels and mobile networks put many people behind one address. When an address
					has successful logins by several mailboxes, one device’s failed logins no longer get everyone there
					banned: a username that is not a mailbox only notifies you, wrong passwords lock just that mailbox for
					that address. Wrong passwords for 3 or more mailboxes are still banned.
				</Card.Description>
			</div>
			<Button variant="outline" size="sm" onclick={load} disabled={loading}>
				<RefreshCw class={cn('mr-2 h-4 w-4', loading && 'animate-spin')} />Refresh
			</Button>
		</div>
	</Card.Header>
	<Card.Content class="grid gap-6">
		{#if loading && !status}
			<Skeleton class="h-24 w-full" />
		{:else if !status}
			<EmptyState icon={AlertTriangle} title="Could not load shared addresses" description={loadError ?? 'Unknown error'} />
		{:else}
			{#if fileStale}
				<p class="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/5 p-3 text-sm">
					<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
					<span>
						The list fail2ban reads has not been updated for more than 15 minutes{status.state_file_updated
							? ` (last ${relativeTime(status.state_file_updated)})`
							: ''}. Until it is, fail2ban bans shared addresses as before. The panel rewrites it every 2 minutes.
					</span>
				</p>
			{/if}

			<!-- Addresses -->
			<div class="grid gap-3">
				<div class="flex items-center justify-between gap-2">
					<h3 class="text-sm font-medium">Addresses with successful logins (last {status.settings.window_hours} h)</h3>
					<div class="flex items-center gap-2">
						<Switch id="shared-show-all" checked={showAll} onCheckedChange={(v) => (showAll = v)} />
						<Label for="shared-show-all" class="font-normal whitespace-nowrap">Show not shared</Label>
					</div>
				</div>
				{#if addresses.length === 0}
					<p class="text-sm text-muted-foreground">
						{status.settings.enabled
							? 'No shared addresses right now.'
							: 'Off — fail2ban bans every address as before.'}
					</p>
				{:else}
					<div class="overflow-x-auto rounded-md border">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Address</Table.Head>
									<Table.Head class="text-right">Good logins</Table.Head>
									<Table.Head class="text-right">Mailboxes</Table.Head>
									<Table.Head>Recent failures</Table.Head>
									<Table.Head>Last decision</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each addresses as a (a.ip)}
									{@const d = DECISION[a.decision]}
									<Table.Row data-testid="mail-shared-row">
										<Table.Cell class="font-mono text-xs break-all">{a.ip}</Table.Cell>
										<Table.Cell class="text-right tabular-nums">{fmtNum(a.good_logins)}</Table.Cell>
										<Table.Cell class="text-right tabular-nums">{fmtNum(a.mailboxes)}</Table.Cell>
										<Table.Cell class="max-w-md text-xs">
											{#if a.unknown_user_failures + a.wrong_password_failures === 0}
												<span class="text-muted-foreground">None</span>
											{:else}
												<span class="break-all">{failuresText(a)}</span>
											{/if}
										</Table.Cell>
										<Table.Cell class="whitespace-nowrap">
											<Badge variant="outline" class={d.cls} title={d.text}>{d.label}</Badge>
											<span class="block text-xs text-muted-foreground" title={formatDateTime(a.decided_at)}>
												since {relativeTime(a.decided_at)}
											</span>
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
				{/if}
			</div>

			<!-- Locks -->
			{#if status.locks.length > 0}
				<div class="grid gap-3">
					<h3 class="text-sm font-medium">Mailboxes locked for one address</h3>
					<div class="overflow-x-auto rounded-md border">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Mailbox</Table.Head>
									<Table.Head>Address</Table.Head>
									<Table.Head class="text-right">Wrong passwords</Table.Head>
									<Table.Head>Until</Table.Head>
									<Table.Head class="text-right"><span class="sr-only">Actions</span></Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each status.locks as l (`${l.email}|${l.ip}`)}
									<Table.Row>
										<Table.Cell class="break-all">{l.email}</Table.Cell>
										<Table.Cell class="font-mono text-xs break-all">{l.ip}</Table.Cell>
										<Table.Cell class="text-right tabular-nums">{fmtNum(l.failures)}</Table.Cell>
										<Table.Cell class="whitespace-nowrap" title={formatDateTime(l.locked_until)}>
											{formatDateTime(l.locked_until)}
										</Table.Cell>
										<Table.Cell class="text-right">
											<Button
												variant="ghost"
												size="sm"
												onclick={() => unlock(l.email, l.ip)}
												disabled={unlocking !== null}
												aria-label="Unlock {l.email} for {l.ip}"
											>
												{#if unlocking === `${l.email}|${l.ip}`}
													<Loader2 class="mr-1 h-3.5 w-3.5 animate-spin" />
												{:else}
													<LockOpen class="mr-1 h-3.5 w-3.5" />
												{/if}
												Unlock
											</Button>
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
				</div>
			{/if}

			<!-- Notifications -->
			<div class="grid gap-3">
				<h3 class="flex items-center gap-2 text-sm font-medium"><Bell class="h-4 w-4" />Notifications (last 7 days)</h3>
				{#if status.notices.length === 0}
					<p class="text-sm text-muted-foreground">None.</p>
				{:else}
					<ul class="grid gap-2">
						{#each status.notices as n (`${n.ip}|${n.subject}|${n.kind}|${n.created_at}`)}
							<li class="rounded-md border p-3 text-sm">
								<div class="mb-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
									<Badge variant="outline">
										{n.kind === 'unknown_user' ? 'Not a mailbox' : n.kind === 'mailbox_locked' ? 'Mailbox locked for address' : 'Guessing — banned'}
									</Badge>
									<span title={formatDateTime(n.created_at)}>{relativeTime(n.created_at)}</span>
								</div>
								<p class="break-words">{n.message}</p>
							</li>
						{/each}
					</ul>
				{/if}
			</div>

			<!-- Settings -->
			<div class="grid gap-4 border-t pt-5">
				<div class="flex items-center gap-3">
					<Switch id="shared-enabled" bind:checked={fEnabled} disabled={saving} />
					<Label for="shared-enabled">Trust shared addresses</Label>
				</div>
				<div class="grid gap-4 sm:grid-cols-3">
					<div class="grid gap-1.5">
						<Label for="shared-logins">Successful logins</Label>
						<Input id="shared-logins" type="number" min="1" max="1000" bind:value={fLogins} disabled={saving || !fEnabled} />
					</div>
					<div class="grid gap-1.5">
						<Label for="shared-mailboxes">By at least this many mailboxes</Label>
						<Input id="shared-mailboxes" type="number" min="1" max="100" bind:value={fMailboxes} disabled={saving || !fEnabled} />
					</div>
					<div class="grid gap-1.5">
						<Label for="shared-window">Within (hours)</Label>
						<Input id="shared-window" type="number" min="1" max="72" bind:value={fWindow} disabled={saving || !fEnabled} />
					</div>
					<div class="grid gap-1.5">
						<Label for="shared-failures">Failures before a notice or lock</Label>
						<Input id="shared-failures" type="number" min="2" max="100" bind:value={fFailures} disabled={saving || !fEnabled} />
					</div>
					<div class="grid gap-1.5">
						<Label for="shared-lock">Mailbox locked for the address (hours)</Label>
						<Input id="shared-lock" type="number" min="1" max="720" bind:value={fLockHours} disabled={saving || !fEnabled} />
					</div>
				</div>
				<p class="text-xs text-muted-foreground">
					Addresses without successful logins are always banned as before. If the panel stops updating the list,
					fail2ban bans shared addresses as before after 15 minutes.
				</p>
				<div class="flex flex-col-reverse gap-3 sm:flex-row sm:items-center sm:justify-end">
					{#if formError}
						<p class="text-sm text-destructive">{formError}</p>
					{/if}
					{#if dirty && status}
						<Button variant="ghost" onclick={() => status && setForm(status.settings)} disabled={saving}>Reset</Button>
					{/if}
					<Button onclick={save} disabled={saving || !dirty || !!formError} data-testid="mail-shared-settings-save">
						{#if saving}
							<Loader2 class="mr-2 h-4 w-4 animate-spin" />
						{:else}
							<Save class="mr-2 h-4 w-4" />
						{/if}
						Save
					</Button>
				</div>
			</div>
		{/if}
	</Card.Content>
</Card.Root>
