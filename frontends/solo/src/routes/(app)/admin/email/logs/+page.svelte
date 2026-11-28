<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { ScrollText, Search, RefreshCw, ShieldAlert, ChevronDown, ChevronRight } from '@lucide/svelte';
	import { emailAdminApi, type MailLogEntry, type MailLogSummary } from '$lib/api/email-admin';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Select from '$lib/components/ui/select';

	let loading = $state(true);
	let entries = $state<MailLogEntry[]>([]);
	let summary = $state<MailLogSummary | null>(null);
	let expanded = $state<Set<number>>(new Set());

	// What the table shows: real mail (accepted by the server) by default;
	// refused attempts — mostly spam bots knocking on port 25 — are counted
	// and one click away.
	let view = $state<'mail' | 'refused' | 'all'>('mail');
	/** The view the shown results were fetched for. */
	let fetchedView = $state<'mail' | 'refused' | 'all'>('mail');

	/** Plain names of the refused-attempt categories (MailLogEntry.category). */
	const REFUSED_LABELS: Record<string, string> = {
		relay_attempt: 'Relay bots (tried to send through this server)',
		spoofed_sender: 'Fake sender from a hosted domain',
		sender_not_owned: 'Mailbox sending as an address it does not own',
		not_logged_in: 'Tried to send without logging in',
		blocklisted: 'Sender on a spam blocklist',
		unknown_recipient: 'No such mailbox here',
		mailbox_full: 'Mailbox full',
		greylisted: 'Greylisted (will retry)',
		bad_helo: 'Invalid server name (HELO)',
		no_reverse_dns: 'No reverse DNS',
		unknown_domain: 'Domain does not exist',
		spf_fail: 'Failed SPF',
		other: 'Other'
	};
	const refusedCategories = $derived(
		Object.entries(summary?.refused_by_category ?? {}).sort((a, b) => b[1] - a[1])
	);

	// Filters
	let filterFrom = $state('');
	let filterTo = $state('');
	let filterStatus = $state('');

	onMount(async () => {
		await searchLogs();
	});

	async function searchLogs() {
		loading = true;
		try {
			// "Rejected" are all refused attempts: show them whatever the view.
			const kind = filterStatus.startsWith('reject') ? 'all' : view;
			const result = await emailAdminApi.searchLogs({
				from: filterFrom || undefined,
				to: filterTo || undefined,
				status: filterStatus || undefined,
				kind,
				limit: 200
			});
			entries = result.entries;
			summary = result.summary;
			fetchedView = kind;
			expanded = new Set();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to search logs');
		} finally {
			loading = false;
		}
	}

	function getStatusColor(status: string): 'default' | 'secondary' | 'outline' | 'destructive' {
		const s = status.toLowerCase();
		if (s.startsWith('sent')) return 'default';
		if (s.startsWith('bounced') || s.startsWith('reject')) return 'destructive';
		if (s.startsWith('deferred')) return 'secondary';
		return 'outline';
	}

	function setView(v: 'mail' | 'refused' | 'all') {
		view = v;
		if (filterStatus.startsWith('reject')) filterStatus = '';
		void searchLogs();
	}

	function toggleExpanded(i: number) {
		const next = new Set(expanded);
		if (next.has(i)) next.delete(i);
		else next.add(i);
		expanded = next;
	}

	function handleKeyDown(e: KeyboardEvent) {
		if (e.key === 'Enter') searchLogs();
	}
</script>

<svelte:head>
	<title>Delivery Logs - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader title="Delivery Logs" description="Search and analyze email delivery logs." />

	<!-- Filters -->
	<Card.Root>
		<Card.Content>
			<div class="flex flex-wrap items-end gap-4">
				<div class="space-y-2 flex-1 min-w-[200px]">
					<Label for="filter-from">From</Label>
					<Input
						id="filter-from"
						placeholder="sender@example.com"
						bind:value={filterFrom}
						onkeydown={handleKeyDown}
					/>
				</div>
				<div class="space-y-2 flex-1 min-w-[200px]">
					<Label for="filter-to">To</Label>
					<Input
						id="filter-to"
						placeholder="recipient@example.com"
						bind:value={filterTo}
						onkeydown={handleKeyDown}
					/>
				</div>
				<div class="space-y-2 min-w-[150px]">
					<Label>Status</Label>
					<Select.Root
						type="single"
						value={filterStatus}
						onValueChange={(v) => (filterStatus = v)}
					>
						<Select.Trigger>
							{filterStatus || 'All'}
						</Select.Trigger>
						<Select.Content>
							<Select.Item value="" label="All">All</Select.Item>
							<Select.Item value="sent" label="Sent">Sent</Select.Item>
							<Select.Item value="bounced" label="Bounced">Bounced</Select.Item>
							<Select.Item value="deferred" label="Deferred">Deferred</Select.Item>
							<Select.Item value="reject" label="Rejected">Rejected</Select.Item>
						</Select.Content>
					</Select.Root>
				</div>
				<Button onclick={searchLogs}>
					<Search class="mr-1.5 h-4 w-4" />
					Search
				</Button>
			</div>
		</Card.Content>
	</Card.Root>

	{#if summary}
		<div class="space-y-2">
			<div class="flex flex-wrap items-center gap-2" role="group" aria-label="What to show">
				<Button
					size="sm"
					variant={fetchedView === 'mail' ? 'default' : 'outline'}
					aria-pressed={fetchedView === 'mail'}
					disabled={loading}
					onclick={() => setView('mail')}
				>
					Real mail
					<Badge variant="secondary" class="ml-1.5">{summary.mail}</Badge>
				</Button>
				<Button
					size="sm"
					variant={fetchedView === 'refused' ? 'default' : 'outline'}
					aria-pressed={fetchedView === 'refused'}
					disabled={loading}
					onclick={() => setView('refused')}
				>
					<ShieldAlert class="mr-1.5 h-4 w-4" />
					{summary.refused} refused attempt{summary.refused !== 1 ? 's' : ''} (spam / relay bots)
				</Button>
				<Button
					size="sm"
					variant={fetchedView === 'all' ? 'default' : 'outline'}
					aria-pressed={fetchedView === 'all'}
					disabled={loading}
					onclick={() => setView('all')}
				>
					Everything
				</Button>
			</div>
			{#if fetchedView === 'mail' && summary.refused > 0}
				<p class="text-xs text-muted-foreground">
					Refused attempts are connections this server turned away before accepting anything — mostly
					spam bots and machines trying to send through it. They are not mail you sent or received, so
					they are hidden here.
				</p>
			{:else if fetchedView === 'refused' && refusedCategories.length > 0}
				<div class="flex flex-wrap gap-1.5 text-xs" aria-label="Refused attempts by reason">
					{#each refusedCategories as [category, count] (category)}
						<Badge variant="outline" class="font-normal">
							{REFUSED_LABELS[category] ?? category}: {count}
						</Badge>
					{/each}
				</div>
			{/if}
		</div>
	{/if}

	{#if loading}
		<Skeleton class="h-64 w-full" />
	{:else if entries.length === 0}
		<EmptyState
			icon={ScrollText}
			title={fetchedView === 'mail' && (summary?.refused ?? 0) > 0 ? 'No real mail' : 'No log entries'}
			description={fetchedView === 'mail' && (summary?.refused ?? 0) > 0
				? 'No accepted mail matches your search — only refused attempts (see the button above).'
				: 'No delivery log entries match your search criteria.'}
		/>
	{:else}
		<Card.Root>
			<Card.Header>
				<Card.Title>{entries.length} result{entries.length !== 1 ? 's' : ''}</Card.Title>
			</Card.Header>
			<Card.Content>
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head class="w-8"><span class="sr-only">Expand</span></Table.Head>
								<Table.Head>Timestamp</Table.Head>
								<Table.Head>From</Table.Head>
								<Table.Head>To</Table.Head>
								<Table.Head>Status</Table.Head>
								<Table.Head>Relay</Table.Head>
								<Table.Head>Delay</Table.Head>
								<Table.Head>Detail</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each entries as entry, i (i)}
								{@const isOpen = expanded.has(i)}
								<Table.Row class={isOpen ? 'border-b-0 bg-muted/40' : ''}>
									<Table.Cell class="px-2">
										<Button
											variant="ghost"
											size="icon"
											class="h-7 w-7"
											aria-expanded={isOpen}
											aria-label={isOpen ? 'Hide full detail' : 'Show full detail'}
											onclick={() => toggleExpanded(i)}
										>
											{#if isOpen}
												<ChevronDown class="h-4 w-4" />
											{:else}
												<ChevronRight class="h-4 w-4" />
											{/if}
										</Button>
									</Table.Cell>
									<Table.Cell class="whitespace-nowrap text-sm text-muted-foreground">
										{entry.timestamp}
									</Table.Cell>
									<Table.Cell class="text-sm max-w-[200px] truncate">{entry.from || '-'}</Table.Cell>
									<Table.Cell class="text-sm max-w-[200px] truncate">{entry.to || '-'}</Table.Cell>
									<Table.Cell>
										<Badge variant={getStatusColor(entry.status)}>
											{entry.status || '-'}
										</Badge>
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground max-w-[150px] truncate">
										{entry.relay || '-'}
									</Table.Cell>
									<Table.Cell class="text-sm text-muted-foreground">{entry.delay || '-'}</Table.Cell>
									<Table.Cell
										class={'text-sm max-w-xs truncate ' + (entry.reason ? '' : 'text-muted-foreground')}
										title={entry.reason ? `${entry.reason}\n\n${entry.detail}` : entry.detail}
									>
										{entry.reason || entry.detail || '-'}
									</Table.Cell>
								</Table.Row>
								{#if isOpen}
									<Table.Row class="bg-muted/40 hover:bg-muted/40">
										<Table.Cell></Table.Cell>
										<Table.Cell colspan={7} class="pt-0 pb-3">
											<dl class="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-[auto_1fr]">
												{#if entry.reason}
													<dt class="text-muted-foreground">In plain words</dt>
													<dd>{entry.reason}</dd>
												{/if}
												<dt class="text-muted-foreground">Server answer</dt>
												<dd class="font-mono text-xs break-all whitespace-pre-wrap">
													{entry.detail || '-'}
												</dd>
												{#if entry.relay}
													<dt class="text-muted-foreground">Relay</dt>
													<dd class="font-mono text-xs break-all">{entry.relay}</dd>
												{/if}
											</dl>
										</Table.Cell>
									</Table.Row>
								{/if}
							{/each}
						</Table.Body>
					</Table.Root>
				</div>
			</Card.Content>
		</Card.Root>
	{/if}
</div>
