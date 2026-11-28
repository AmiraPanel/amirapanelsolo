<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { securityApi } from '$lib/api/security';
	import type { NotificationChannel } from '$lib/types';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import SummaryCard from '$lib/components/security/summary-card.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Checkbox } from '$lib/components/ui/checkbox';
	import { Switch } from '$lib/components/ui/switch';
	import * as Card from '$lib/components/ui/card';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Select from '$lib/components/ui/select';
	import {
		Bell,
		Plus,
		Trash2,
		RefreshCw,
		Pencil,
		Send,
		Mail,
		Webhook,
		MessageSquare,
		CircleCheck,
		CircleAlert,
		Clock
	} from '@lucide/svelte';

	let loading = $state(true);
	let channels = $state<NotificationChannel[]>([]);

	// Dialog
	let dialogOpen = $state(false);
	let editing = $state<NotificationChannel | null>(null);
	let channelType = $state('email');
	let channelName = $state('');
	let minSeverity = $state('medium');
	let channelActive = $state(true);
	let channelCriticalAlerts = $state(true);
	let saving = $state(false);

	// Dynamic config fields
	let configEmail = $state('');
	let configWebhookUrl = $state('');
	let configTelegramBotToken = $state('');
	let configTelegramChatId = $state('');
	let configDiscordUrl = $state('');

	// Event types the panel records (from the API: only events the backend
	// really sends; this list is the fallback).
	let eventTypes = $state<{ type: string; label: string }[]>([
		{ type: 'malware_detected', label: 'Malware found by a scheduled scan' },
		{ type: 'rootkit_found', label: 'Rootkit scan warnings' },
		{ type: 'suspicious_process', label: 'Suspicious process' },
		{ type: 'lynis_score_drop', label: 'Lynis hardening score dropped' },
		{ type: 'rbl_listing', label: 'IP listed on a blocklist (RBL)' },
		{ type: 'mail_login_attack', label: 'Password guessing on a mailbox' },
		{ type: 'mail_shared_address', label: 'Shared mail address: mistyped login, mailbox locked for one address, or guessing' },
		{ type: 'mail_sending_abuse', label: 'Mailbox paused or bouncing a lot (sending limits)' },
		{ type: 'cloudflare_lockdown_disabled', label: 'Cloudflare lockdown turned off automatically' },
		{ type: 'security_checkup', label: 'Security checkup found new problems' },
		{ type: 'bot_scraping', label: 'A bot is copying a website (scraping)' },
		{ type: 'bot_login_campaign', label: 'WordPress login attack on several websites' },
		{ type: 'bot_impostor', label: 'Fake search engine crawlers' },
		{ type: 'bot_auto_blocked', label: 'Addresses blocked automatically (Auto-protect)' },
		{ type: 'outbound_abuse', label: 'An account attacks or scrapes other servers' }
	]);
	// An empty filter means every event type, including ones added later.
	let allEvents = $state(true);
	let selectedEvents = $state<Set<string>>(new Set());

	const severityHelp: Record<string, string> = {
		low: 'Everything, including low-importance notices.',
		medium: 'Lynis score drops, shared mail addresses and everything more serious.',
		high: 'Malware, rootkits, RBL listings, suspicious processes, password guessing on a mailbox.',
		critical: 'Only critical events.'
	};

	// Delete
	let deleteOpen = $state(false);
	let deletingId = $state<number | null>(null);

	// Test
	let testingId = $state<number | null>(null);

	async function loadChannels() {
		loading = true;
		try {
			channels = await securityApi.listNotificationChannels();
		} catch (err) {
			toast.error('Failed to load notification channels', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	async function loadEventTypes() {
		try {
			const res = await securityApi.securityEventTypes();
			if (res.event_types.length > 0) eventTypes = res.event_types;
		} catch {
			// keep the built-in list
		}
	}

	onMount(() => {
		loadChannels();
		loadEventTypes();
	});

	function labelFor(type: string): string {
		return eventTypes.find((e) => e.type === type)?.label ?? type.replace(/_/g, ' ');
	}

	function openAdd() {
		editing = null;
		channelName = '';
		channelType = 'email';
		minSeverity = 'medium';
		channelActive = true;
		channelCriticalAlerts = true;
		configEmail = '';
		configWebhookUrl = '';
		configTelegramBotToken = '';
		configTelegramChatId = '';
		configDiscordUrl = '';
		allEvents = true;
		selectedEvents = new Set();
		dialogOpen = true;
	}

	function openEdit(ch: NotificationChannel) {
		editing = ch;
		channelName = ch.name;
		channelType = ch.channel_type;
		minSeverity = ch.min_severity;
		channelActive = ch.is_active;
		channelCriticalAlerts = ch.critical_alerts ?? true;
		// Names nothing sends (older pages offered some) are dropped.
		const known = ch.event_filters.filter((t) => eventTypes.some((e) => e.type === t));
		allEvents = known.length === 0;
		selectedEvents = new Set(known);

		configEmail = String(ch.config.to ?? ch.config.email ?? '');
		configWebhookUrl = String(ch.config.url ?? '');
		configTelegramBotToken = String(ch.config.bot_token ?? '');
		configTelegramChatId = String(ch.config.chat_id ?? '');
		// The Discord URL is a secret kept server-side: leave blank = keep it.
		configDiscordUrl = '';
		dialogOpen = true;
	}

	function buildConfig(): Record<string, unknown> {
		switch (channelType) {
			case 'email':
				return { to: configEmail.trim() };
			case 'webhook':
				return { url: configWebhookUrl.trim() };
			case 'telegram':
				return { bot_token: configTelegramBotToken.trim(), chat_id: configTelegramChatId.trim() };
			case 'discord':
				return { url: configDiscordUrl.trim() };
			default:
				return {};
		}
	}

	async function handleSave() {
		if (!channelName.trim()) {
			toast.error('Channel name is required');
			return;
		}
		if (!allEvents && selectedEvents.size === 0) {
			toast.error('Pick at least one event type, or choose all events');
			return;
		}
		saving = true;
		try {
			const data = {
				name: channelName.trim(),
				channel_type: channelType,
				config: buildConfig(),
				event_filters: allEvents ? [] : [...selectedEvents],
				min_severity: minSeverity,
				is_active: channelActive,
				critical_alerts: channelCriticalAlerts
			};
			if (editing) {
				await securityApi.updateNotificationChannel(editing.id, data);
				toast.success('Channel updated');
			} else {
				await securityApi.createNotificationChannel(data);
				toast.success('Channel created');
			}
			dialogOpen = false;
			await loadChannels();
		} catch (err) {
			toast.error('Failed to save channel', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			saving = false;
		}
	}

	function openDelete(id: number) {
		deletingId = id;
		deleteOpen = true;
	}

	async function handleDelete() {
		if (deletingId === null) return;
		try {
			await securityApi.deleteNotificationChannel(deletingId);
			toast.success('Channel deleted');
			deleteOpen = false;
			await loadChannels();
		} catch (err) {
			toast.error('Failed to delete channel', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	async function handleTest(ch: NotificationChannel) {
		testingId = ch.id;
		try {
			await securityApi.testNotificationChannel(ch.id);
			if (ch.channel_type === 'email') {
				toast.success('Test email handed to the server’s mail system', {
					description: `Check ${String(ch.config.to ?? '')} (and its spam folder) in a minute.`
				});
			} else {
				toast.success('Test notification delivered');
			}
		} catch (err) {
			toast.error('Test notification failed', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			testingId = null;
		}
	}

	function toggleEvent(event: string) {
		const next = new Set(selectedEvents);
		if (next.has(event)) {
			next.delete(event);
		} else {
			next.add(event);
		}
		selectedEvents = next;
	}

	function channelIcon(type: string) {
		switch (type) {
			case 'email':
				return Mail;
			case 'webhook':
				return Webhook;
			case 'telegram':
				return MessageSquare;
			case 'discord':
				return MessageSquare;
			default:
				return Bell;
		}
	}

	function channelTarget(ch: NotificationChannel): string {
		switch (ch.channel_type) {
			case 'email':
				return String(ch.config.to ?? ch.config.email ?? '');
			case 'webhook':
				return String(ch.config.url ?? '');
			case 'telegram':
				return `chat ${String(ch.config.chat_id ?? '')}`;
			case 'discord':
				return 'Discord webhook';
			default:
				return '';
		}
	}

	function severityBadgeClass(severity: string): string {
		switch (severity) {
			case 'critical':
				return 'bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/20';
			case 'high':
				return 'bg-orange-500/15 text-orange-700 dark:text-orange-400 border-orange-500/20';
			case 'medium':
				return 'bg-yellow-500/15 text-yellow-700 dark:text-yellow-400 border-yellow-500/20';
			default:
				return 'bg-blue-500/15 text-blue-700 dark:text-blue-400 border-blue-500/20';
		}
	}

	function formatDate(d?: string | null): string {
		return d ? new Date(d).toLocaleString() : '';
	}

	const typeLabels: Record<string, string> = { email: 'Email', webhook: 'Webhook', telegram: 'Telegram', discord: 'Discord' };
</script>

<svelte:head>
	<title>Security Notifications - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Security Notifications"
		description="Where security events are sent: malware found, rootkit warnings, blocklist listings, password guessing on a mailbox and more"
	>
		{#snippet actions()}
			<Button variant="outline" onclick={loadChannels} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
			<Button onclick={openAdd}>
				<Plus class="mr-2 h-4 w-4" />
				Add Channel
			</Button>
		{/snippet}
	</PageHeader>

	<SummaryCard />
	<p class="text-sm text-muted-foreground">
		Every event that reaches a channel's minimum severity and matches its event filter is sent to that
		channel when it happens. With no channel at all, serious events go to your account's email address.
		All events stay listed on the Security overview.
	</p>

	{#if loading}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
			{#each Array(3) as _, i (i)}
				<Skeleton class="h-48 w-full" />
			{/each}
		</div>
	{:else if channels.length === 0}
		<EmptyState
			icon={Bell}
			title="No notification channels"
			description="Add an email, webhook, or Telegram channel to receive security alerts."
		>
			{#snippet actions()}
				<Button onclick={openAdd}>
					<Plus class="mr-2 h-4 w-4" />
					Add Channel
				</Button>
			{/snippet}
		</EmptyState>
	{:else}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
			{#each channels as ch (ch.id)}
				{@const Icon = channelIcon(ch.channel_type)}
				<Card.Root data-testid="notification-channel" data-channel-name={ch.name}>
					<Card.Header>
						<div class="flex items-center justify-between gap-2">
							<div class="flex min-w-0 items-center gap-2">
								<div class="rounded-md bg-muted p-2">
									<Icon class="h-4 w-4" />
								</div>
								<div class="min-w-0">
									<Card.Title class="truncate text-base">{ch.name}</Card.Title>
									<p class="truncate text-xs text-muted-foreground" title={channelTarget(ch)}>
										{typeLabels[ch.channel_type] ?? ch.channel_type} · {channelTarget(ch)}
									</p>
								</div>
							</div>
							{#if ch.is_active}
								<Badge class="bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/20">Active</Badge>
							{:else}
								<Badge variant="secondary">Off</Badge>
							{/if}
						</div>
					</Card.Header>
					<Card.Content class="space-y-3">
						<div class="flex items-center gap-2">
							<span class="text-xs text-muted-foreground">Min severity:</span>
							<Badge class={severityBadgeClass(ch.min_severity)}>
								{ch.min_severity}
							</Badge>
						</div>
						<div>
							{#if ch.event_filters.length === 0}
								<p class="text-xs text-muted-foreground">Events: all types</p>
							{:else}
								<p class="mb-1 text-xs text-muted-foreground">Events ({ch.event_filters.length}):</p>
								<div class="flex flex-wrap gap-1">
									{#each ch.event_filters.slice(0, 4) as evt (evt)}
										<Badge variant="secondary" class="text-xs">{labelFor(evt)}</Badge>
									{/each}
									{#if ch.event_filters.length > 4}
										<Badge variant="secondary" class="text-xs">+{ch.event_filters.length - 4} more</Badge>
									{/if}
								</div>
							{/if}
						</div>
						<div class="text-xs" data-testid="last-delivery">
							{#if !ch.last_status}
								<span class="text-muted-foreground">Nothing sent yet</span>
							{:else if ch.last_status === 'sent'}
								<span class="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
									<CircleCheck class="h-3.5 w-3.5" /> Last alert delivered {formatDate(ch.last_attempt_at)}
								</span>
							{:else if ch.last_status === 'pending'}
								<span class="inline-flex items-center gap-1 text-muted-foreground">
									<Clock class="h-3.5 w-3.5" /> Sending{ch.last_error ? ' (retrying)' : ''}…
								</span>
							{:else}
								<span class="inline-flex items-start gap-1 text-destructive">
									<CircleAlert class="mt-0.5 h-3.5 w-3.5 shrink-0" />
									<span>Last alert failed {formatDate(ch.last_attempt_at)}{ch.last_error ? `: ${ch.last_error}` : ''}</span>
								</span>
							{/if}
						</div>
						<div class="flex gap-1 pt-2">
							<Button variant="ghost" size="icon" class="h-8 w-8" onclick={() => openEdit(ch)}>
								<Pencil class="h-4 w-4" />
								<span class="sr-only">Edit {ch.name}</span>
							</Button>
							<Button
								variant="ghost"
								size="sm"
								class="h-8"
								disabled={testingId === ch.id}
								onclick={() => handleTest(ch)}
							>
								{#if testingId === ch.id}
									<RefreshCw class="mr-1 h-4 w-4 animate-spin" />
								{:else}
									<Send class="mr-1 h-4 w-4" />
								{/if}
								Test
								<span class="sr-only"> {ch.name}</span>
							</Button>
							<Button
								variant="ghost"
								size="icon"
								class="h-8 w-8 text-destructive hover:text-destructive"
								onclick={() => openDelete(ch.id)}
							>
								<Trash2 class="h-4 w-4" />
								<span class="sr-only">Delete {ch.name}</span>
							</Button>
						</div>
					</Card.Content>
				</Card.Root>
			{/each}
		</div>
	{/if}
</div>

<!-- Add/Edit Dialog -->
<Dialog.Root bind:open={dialogOpen}>
	<Dialog.Content class="sm:max-w-[550px]">
		<Dialog.Header>
			<Dialog.Title>{editing ? 'Edit Channel' : 'Add Channel'}</Dialog.Title>
			<Dialog.Description>Where and which security alerts to send.</Dialog.Description>
		</Dialog.Header>
		<div class="grid max-h-[60vh] gap-4 overflow-y-auto py-4 pr-1">
			<div class="space-y-2">
				<Label for="ch-name">Channel Name</Label>
				<Input id="ch-name" bind:value={channelName} disabled={saving} placeholder="e.g., Admin Email" maxlength={100} />
			</div>

			<div class="space-y-2">
				<Label for="sel-channel-type">Channel Type</Label>
				<Select.Root type="single" bind:value={channelType}>
					<Select.Trigger id="sel-channel-type" class="w-full" disabled={saving || editing !== null}>
						{typeLabels[channelType] ?? channelType}
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="email">Email</Select.Item>
						<Select.Item value="webhook">Webhook</Select.Item>
						<Select.Item value="telegram">Telegram</Select.Item>
						<Select.Item value="discord">Discord</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>

			<!-- Dynamic config fields -->
			{#if channelType === 'email'}
				<div class="space-y-2">
					<Label for="cfg-email">Send to</Label>
					<Input id="cfg-email" type="text" bind:value={configEmail} disabled={saving} placeholder="admin@example.com" />
					<p class="text-xs text-muted-foreground">
						One address, or several separated by commas. Sent by this server's own mail system.
					</p>
				</div>
			{:else if channelType === 'webhook'}
				<div class="space-y-2">
					<Label for="cfg-url">Webhook URL</Label>
					<Input id="cfg-url" bind:value={configWebhookUrl} disabled={saving} placeholder="https://..." />
					<p class="text-xs text-muted-foreground">
						Receives a JSON POST: subject, body, server, timestamp, test, and the event (type, severity,
						account, IP, details).
					</p>
				</div>
			{:else if channelType === 'telegram'}
				<div class="space-y-2">
					<Label for="cfg-token">Bot Token</Label>
					<Input id="cfg-token" bind:value={configTelegramBotToken} disabled={saving} placeholder="123456:ABC-DEF..." />
				</div>
				<div class="space-y-2">
					<Label for="cfg-chatid">Chat ID</Label>
					<Input id="cfg-chatid" bind:value={configTelegramChatId} disabled={saving} placeholder="-100123456789" />
				</div>
			{:else if channelType === 'discord'}
				<div class="space-y-2">
					<Label for="cfg-discord">Discord Webhook URL</Label>
					<Input id="cfg-discord" bind:value={configDiscordUrl} disabled={saving} placeholder={editing ? 'Leave blank to keep the saved URL' : 'https://discord.com/api/webhooks/...'} />
					<p class="text-xs text-muted-foreground">
						Server Settings → Integrations → Webhooks in Discord. The URL holds a token, so it is stored encrypted and never shown again.
					</p>
				</div>
			{/if}

			<div class="space-y-2">
				<Label for="sel-minimum-severity">Minimum Severity</Label>
				<Select.Root type="single" bind:value={minSeverity}>
					<Select.Trigger id="sel-minimum-severity" class="w-full" disabled={saving}>
						{minSeverity}
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="low">Low</Select.Item>
						<Select.Item value="medium">Medium</Select.Item>
						<Select.Item value="high">High</Select.Item>
						<Select.Item value="critical">Critical</Select.Item>
					</Select.Content>
				</Select.Root>
				<p class="text-xs text-muted-foreground">{severityHelp[minSeverity] ?? ''}</p>
			</div>

			<div class="space-y-2">
				<Label>Events</Label>
				<label class="flex cursor-pointer items-center gap-2 text-sm">
					<Checkbox
						id="ev-all"
						checked={allEvents}
						onCheckedChange={(v) => (allEvents = v === true)}
						disabled={saving}
						aria-label="All event types"
					/>
					<span>All event types (including ones added later)</span>
				</label>
				{#if !allEvents}
					<div class="grid grid-cols-1 gap-2 pl-6 sm:grid-cols-2">
						{#each eventTypes as evt (evt.type)}
							<label class="flex cursor-pointer items-center gap-2 text-sm">
								<Checkbox
									checked={selectedEvents.has(evt.type)}
									onCheckedChange={() => toggleEvent(evt.type)}
									disabled={saving}
									aria-label={evt.label}
								/>
								<span>{evt.label}</span>
							</label>
						{/each}
					</div>
				{/if}
			</div>

			<div class="flex items-center justify-between rounded-md border p-3">
				<div>
					<Label for="ch-active">Active</Label>
					<p class="text-xs text-muted-foreground">Switch off to pause alerts without deleting the channel.</p>
				</div>
				<Switch id="ch-active" bind:checked={channelActive} disabled={saving} />
			</div>

			<div class="flex items-center justify-between rounded-md border p-3">
				<div>
					<Label for="ch-critical">Critical alerts + approvals</Label>
					<p class="text-xs text-muted-foreground">Send the AI Security Guard’s critical alerts and one-tap approvals to this channel.</p>
				</div>
				<Switch id="ch-critical" bind:checked={channelCriticalAlerts} disabled={saving} />
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (dialogOpen = false)} disabled={saving}>Cancel</Button>
			<Button onclick={handleSave} disabled={saving}>
				{saving ? 'Saving...' : editing ? 'Update' : 'Create'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Delete Confirmation -->
<ConfirmDialog
	bind:open={deleteOpen}
	title="Delete Notification Channel"
	description="Are you sure you want to delete this notification channel?"
	confirmLabel="Delete"
	onConfirm={handleDelete}
/>
