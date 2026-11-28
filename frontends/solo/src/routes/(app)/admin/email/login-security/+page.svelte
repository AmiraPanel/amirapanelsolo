<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { ShieldCheck, RefreshCw, Lock, Unlock, KeyRound, Save, AlertTriangle } from '@lucide/svelte';
	import {
		emailAdminApi,
		type LoginSecurityList,
		type LoginSettings,
		type LoginMailboxDetail,
		type LoginMailboxRow,
		type LoginLockMode
	} from '$lib/api/email-admin';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import SharedAddressesCard from '$lib/components/security/shared-addresses-card.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Switch } from '$lib/components/ui/switch';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Select from '$lib/components/ui/select';

	let loading = $state(true);
	let showAll = $state(false);
	let data = $state<LoginSecurityList | null>(null);
	let form = $state<LoginSettings>({ failures: 20, ips: 5, auto_lock: 'weak', lock_hours: 24 });
	let saving = $state(false);

	// Detail dialog
	let detailOpen = $state(false);
	let detail = $state<LoginMailboxDetail | null>(null);
	let detailLoading = $state(false);
	let lockMode = $state<LoginLockMode>('known_ips');
	let lockHours = $state('24');
	let busy = $state(false);

	const autoLockLabels: Record<LoginSettings['auto_lock'], string> = {
		weak: 'Only when the password is weak',
		always: 'Always',
		off: 'Never (alert only)'
	};
	const lockLabels: Record<LoginLockMode, string> = {
		known_ips: 'Known IPs only (last 30 days)',
		webmail_only: 'Webmail only'
	};

	onMount(load);

	async function load() {
		try {
			data = await emailAdminApi.listLoginSecurity(showAll);
			form = { ...data.settings };
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load login protection');
		} finally {
			loading = false;
		}
	}

	async function saveSettings() {
		saving = true;
		try {
			const saved = await emailAdminApi.saveLoginSettings({
				...form,
				failures: Number(form.failures),
				ips: Number(form.ips),
				lock_hours: Number(form.lock_hours)
			});
			form = { ...saved };
			toast.success('Login protection saved');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to save');
		} finally {
			saving = false;
		}
	}

	async function openDetail(row: LoginMailboxRow) {
		detailOpen = true;
		detailLoading = true;
		detail = null;
		try {
			detail = await emailAdminApi.getLoginDetail(row.id);
			lockMode = detail.login_lock ?? 'known_ips';
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load the mailbox');
			detailOpen = false;
		} finally {
			detailLoading = false;
		}
	}

	async function checkPassword() {
		if (!detail) return;
		busy = true;
		try {
			const r = await emailAdminApi.checkMailboxPassword(detail.id);
			detail.password_weak = r.password_weak;
			if (r.password_weak === true) toast.error('The password is weak: change it now');
			else if (r.password_weak === false) toast.success('The password is not a common one');
			else toast.info('This kind of password hash cannot be checked');
			await load();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Check failed');
		} finally {
			busy = false;
		}
	}

	async function setLock(mode: LoginLockMode | null) {
		if (!detail) return;
		busy = true;
		try {
			const h = lockHours.trim() === '' ? null : Number(lockHours);
			detail = await emailAdminApi.setLoginLock(detail.id, mode, mode ? h : null);
			toast.success(mode ? `${detail.email} is locked` : `${detail.email} is unlocked`);
			await load();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed');
		} finally {
			busy = false;
		}
	}

	async function unlockAddress(ip: string) {
		if (!detail) return;
		busy = true;
		try {
			await emailAdminApi.unlockMailboxAddress(detail.email, ip);
			toast.success(`Sign-ins from ${ip} are allowed again`);
			detail = await emailAdminApi.getLoginDetail(detail.id);
			await load();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed');
		} finally {
			busy = false;
		}
	}

	function fmt(ts: string | null): string {
		return ts ? new Date(ts).toLocaleString() : '-';
	}
</script>

<svelte:head>
	<title>Login Protection - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Login Protection"
		description="Failed IMAP/POP3/SMTP logins per mailbox. Password guessing from many IPs — which fail2ban's per-IP bans cannot stop — raises an alert and can lock the mailbox to the IPs it normally uses."
	>
		{#snippet actions()}
			<div class="flex items-center gap-3">
				<div class="flex items-center gap-2">
					<Switch
						id="show-all"
						checked={showAll}
						onCheckedChange={(v) => {
							showAll = v;
							load();
						}}
					/>
					<Label for="show-all" class="text-sm">All mailboxes</Label>
				</div>
				<Button variant="outline" size="sm" onclick={load}>
					<RefreshCw class="mr-1.5 h-3.5 w-3.5" />
					Refresh
				</Button>
			</div>
		{/snippet}
	</PageHeader>

	{#if loading}
		<Skeleton class="h-64 w-full" />
	{:else if data}
		{#if data.under_attack > 0}
			<Card.Root class="border-destructive/60">
				<Card.Content class="flex items-start gap-3 text-sm">
					<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-destructive" />
					<p>
						{data.under_attack} mailbox{data.under_attack === 1 ? ' is' : 'es are'} under a password-guessing
						attack. Open it to check its password and lock its logins.
					</p>
				</Card.Content>
			</Card.Root>
		{/if}

		<Card.Root>
			<Card.Header>
				<Card.Title>Mailboxes</Card.Title>
				<Card.Description>
					{showAll
						? 'Every mailbox.'
						: 'Mailboxes with failed logins in the last 24 hours, a lock, a weak password or a recent attack.'}
				</Card.Description>
			</Card.Header>
			<Card.Content>
				{#if data.mailboxes.length === 0}
					<EmptyState icon={ShieldCheck} title="All quiet" description="No failed mailbox logins in the last 24 hours." />
				{:else}
					<div class="overflow-x-auto rounded-md border">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Mailbox</Table.Head>
									<Table.Head>Failed (24 h)</Table.Head>
									<Table.Head>From IPs</Table.Head>
									<Table.Head>Last login</Table.Head>
									<Table.Head>Status</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each data.mailboxes as m (m.id)}
									<Table.Row class="cursor-pointer" onclick={() => openDetail(m)}>
										<Table.Cell class="text-sm font-medium">{m.email}</Table.Cell>
										<Table.Cell class={m.failures_24h > 0 ? 'text-destructive' : ''}>{m.failures_24h}</Table.Cell>
										<Table.Cell>{m.ips_24h}</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground">
											{#if m.last_login}{fmt(m.last_login)} · {m.last_login_ip}{:else}-{/if}
										</Table.Cell>
										<Table.Cell class="space-x-1">
											{#if m.under_attack}<Badge variant="destructive">under attack</Badge>{/if}
											{#if m.login_lock}<Badge variant="secondary">{m.login_lock === 'known_ips' ? 'known IPs only' : 'webmail only'}</Badge>{/if}
											{#if m.password_weak}<Badge variant="destructive">weak password</Badge>{/if}
											{#if !m.under_attack && !m.login_lock && !m.password_weak}<Badge variant="outline">ok</Badge>{/if}
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
				{/if}
			</Card.Content>
		</Card.Root>

		<Card.Root>
			<Card.Header>
				<Card.Title>Detection</Card.Title>
				<Card.Description>
					An attack is this many failed logins within the last hour or two, from at least this many IPs. The
					panel then alerts you (Security → Notifications), tests the password against common ones and, as set
					below, locks the mailbox to the IPs it used in the last 30 days. The panel's webmail always keeps
					working, and a new password lifts an automatic lock.
				</Card.Description>
			</Card.Header>
			<Card.Content class="space-y-4">
				<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
					<div class="space-y-1.5">
						<Label for="f">Failed logins</Label>
						<Input id="f" type="number" min="3" bind:value={form.failures} />
					</div>
					<div class="space-y-1.5">
						<Label for="i">From at least … IPs</Label>
						<Input id="i" type="number" min="1" bind:value={form.ips} />
					</div>
					<div class="space-y-1.5">
						<Label>Lock automatically</Label>
						<Select.Root
							type="single"
							value={form.auto_lock}
							onValueChange={(v) => (form.auto_lock = v as LoginSettings['auto_lock'])}
						>
							<Select.Trigger>{autoLockLabels[form.auto_lock]}</Select.Trigger>
							<Select.Content>
								{#each Object.entries(autoLockLabels) as [value, label] (value)}
									<Select.Item {value} {label}>{label}</Select.Item>
								{/each}
							</Select.Content>
						</Select.Root>
					</div>
					<div class="space-y-1.5">
						<Label for="h">Automatic lock lasts (hours)</Label>
						<Input id="h" type="number" min="1" max="720" bind:value={form.lock_hours} />
					</div>
				</div>
				<Button onclick={saveSettings} disabled={saving}>
					<Save class="mr-1.5 h-4 w-4" />{saving ? 'Saving…' : 'Save'}
				</Button>
			</Card.Content>
		</Card.Root>
	{/if}

	<!-- Shared addresses: offices / mobile networks behind one address -->
	<SharedAddressesCard />
</div>

<Dialog.Root bind:open={detailOpen}>
	<Dialog.Content class="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
		<Dialog.Header>
			<Dialog.Title>{detail?.email ?? 'Mailbox'}</Dialog.Title>
			<Dialog.Description>Login security of this mailbox.</Dialog.Description>
		</Dialog.Header>
		{#if detailLoading || !detail}
			<Skeleton class="h-48 w-full" />
		{:else}
			<div class="space-y-5 text-sm">
				<div class="flex flex-wrap items-center gap-2">
					{#if detail.under_attack}<Badge variant="destructive">under attack</Badge>{/if}
					{#if detail.login_lock}
						<Badge variant="secondary">
							{detail.login_lock === 'known_ips' ? 'known IPs only' : 'webmail only'}
							{detail.login_lock_until ? ` until ${fmt(detail.login_lock_until)}` : ' until unlocked'}
						</Badge>
					{/if}
					{#if detail.password_weak === true}<Badge variant="destructive">weak password</Badge>{/if}
					{#if detail.password_weak === false}<Badge variant="outline">password not a common one</Badge>{/if}
				</div>
				{#if detail.login_lock_reason}<p class="text-muted-foreground">{detail.login_lock_reason}</p>{/if}

				<div class="flex flex-wrap gap-2">
					<Button variant="outline" size="sm" onclick={checkPassword} disabled={busy}>
						<KeyRound class="mr-1 h-3.5 w-3.5" />Check password
					</Button>
				</div>

				<div class="space-y-2 rounded-md border p-3">
					<div class="font-medium">Limit where it can log in from</div>
					<div class="grid gap-3 sm:grid-cols-3">
						<Select.Root type="single" value={lockMode} onValueChange={(v) => (lockMode = v as LoginLockMode)}>
							<Select.Trigger class="sm:col-span-2">{lockLabels[lockMode]}</Select.Trigger>
							<Select.Content>
								{#each Object.entries(lockLabels) as [value, label] (value)}
									<Select.Item {value} {label}>{label}</Select.Item>
								{/each}
							</Select.Content>
						</Select.Root>
						<Input type="number" min="1" max="720" bind:value={lockHours} placeholder="hours (empty: until unlocked)" />
					</div>
					<p class="text-xs text-muted-foreground">
						Mail apps on other networks stop receiving and sending until it is unlocked; the panel's webmail
						keeps working.
					</p>
					<div class="flex gap-2">
						<Button size="sm" onclick={() => setLock(lockMode)} disabled={busy}>
							<Lock class="mr-1 h-3.5 w-3.5" />Lock
						</Button>
						{#if detail.login_lock}
							<Button size="sm" variant="outline" onclick={() => setLock(null)} disabled={busy}>
								<Unlock class="mr-1 h-3.5 w-3.5" />Unlock
							</Button>
						{/if}
					</div>
				</div>

				{#if (detail.address_locks ?? []).length > 0}
					<div>
						<div class="mb-2 font-medium">Locked for one address</div>
						<p class="mb-2 text-muted-foreground">
							Wrong passwords came from an address many people share, so only this mailbox is blocked from that
							address instead of banning everyone there. Usually a device with an old password.
						</p>
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Address</Table.Head>
									<Table.Head class="text-right">Wrong passwords</Table.Head>
									<Table.Head>Until</Table.Head>
									<Table.Head></Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each detail.address_locks as l (l.ip)}
									<Table.Row>
										<Table.Cell class="font-mono text-xs">{l.ip}</Table.Cell>
										<Table.Cell class="text-right">{l.failures}</Table.Cell>
										<Table.Cell class="text-muted-foreground">{fmt(l.locked_until)}</Table.Cell>
										<Table.Cell class="text-right">
											<Button size="sm" variant="outline" onclick={() => unlockAddress(l.ip)} disabled={busy}>
												<Unlock class="mr-1 h-3.5 w-3.5" />Unlock
											</Button>
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
				{/if}

				<div>
					<div class="mb-2 font-medium">Logged in from</div>
					{#if detail.logins.length === 0}
						<p class="text-muted-foreground">No logins recorded yet.</p>
					{:else}
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>IP</Table.Head>
									<Table.Head>Protocol</Table.Head>
									<Table.Head>Logins</Table.Head>
									<Table.Head>First seen</Table.Head>
									<Table.Head>Last seen</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each detail.logins as l (l.ip)}
									<Table.Row>
										<Table.Cell class="font-mono text-xs">{l.ip}</Table.Cell>
										<Table.Cell>{l.protocol}</Table.Cell>
										<Table.Cell>{l.logins}</Table.Cell>
										<Table.Cell class="text-muted-foreground">{fmt(l.first_seen)}</Table.Cell>
										<Table.Cell class="text-muted-foreground">{fmt(l.last_seen)}</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					{/if}
				</div>

				<div>
					<div class="mb-2 font-medium">Failed logins per hour (48 h)</div>
					{#if detail.hours.length === 0}
						<p class="text-muted-foreground">None.</p>
					{:else}
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Hour</Table.Head>
									<Table.Head>Failed</Table.Head>
									<Table.Head>IPs</Table.Head>
									<Table.Head>Sample</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each detail.hours as h (h.hour)}
									<Table.Row>
										<Table.Cell class="text-muted-foreground">{fmt(h.hour)}</Table.Cell>
										<Table.Cell class="text-destructive">{h.failures}</Table.Cell>
										<Table.Cell>{h.ips}</Table.Cell>
										<Table.Cell class="max-w-xs truncate font-mono text-xs">{h.sample_ips.join(', ')}</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					{/if}
				</div>
			</div>
		{/if}
	</Dialog.Content>
</Dialog.Root>
