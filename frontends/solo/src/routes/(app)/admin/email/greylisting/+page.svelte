<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { Clock, Plus, Trash2, ListFilter, Save, ShieldCheck } from '@lucide/svelte';
	import {
		emailAdminApi,
		type GreylistConfig,
		type WhitelistEntry
	} from '$lib/api/email-admin';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Switch } from '$lib/components/ui/switch';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';

	let loading = $state(true);
	let savingConfig = $state(false);

	// Config state
	let enabled = $state(false);
	let expireHours = $state(1);
	let timeoutMinutes = $state(5);

	// Whitelist state
	let whitelist = $state<WhitelistEntry[]>([]);
	let newDomain = $state('');
	let addingDomain = $state(false);

	// Delete confirmation
	let deleteOpen = $state(false);
	let deleteTarget = $state<WhitelistEntry | null>(null);

	onMount(async () => {
		try {
			const [config, whitelistData] = await Promise.all([
				emailAdminApi.getGreylistConfig(),
				emailAdminApi.listGreylistWhitelist()
			]);
			enabled = config.enabled;
			expireHours = config.expire_hours;
			timeoutMinutes = config.timeout_minutes;
			whitelist = whitelistData;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load greylisting config');
		} finally {
			loading = false;
		}
	});

	async function saveConfig() {
		savingConfig = true;
		try {
			const updated = await emailAdminApi.updateGreylistConfig({
				enabled,
				expire_hours: expireHours,
				timeout_minutes: timeoutMinutes
			});
			enabled = updated.enabled;
			expireHours = updated.expire_hours;
			timeoutMinutes = updated.timeout_minutes;
			toast.success('Greylisting configuration saved');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to save config');
		} finally {
			savingConfig = false;
		}
	}

	async function addDomain() {
		const domain = newDomain.trim().toLowerCase();
		if (!domain) {
			toast.error('Please enter a domain');
			return;
		}
		addingDomain = true;
		try {
			const entry = await emailAdminApi.addGreylistWhitelist({ domain });
			whitelist = [entry, ...whitelist];
			newDomain = '';
			toast.success(`Added ${domain} to greylist whitelist`);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to add domain');
		} finally {
			addingDomain = false;
		}
	}

	function confirmDelete(entry: WhitelistEntry) {
		deleteTarget = entry;
		deleteOpen = true;
	}

	async function handleDelete() {
		if (!deleteTarget) return;
		try {
			await emailAdminApi.removeGreylistWhitelist(deleteTarget.id);
			whitelist = whitelist.filter((w) => w.id !== deleteTarget!.id);
			toast.success(`Removed ${deleteTarget.domain} from whitelist`);
			deleteTarget = null;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to remove domain');
		}
	}

	function handleDomainKeydown(e: KeyboardEvent) {
		if (e.key === 'Enter') {
			e.preventDefault();
			addDomain();
		}
	}
</script>

<svelte:head>
	<title>Greylisting - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Greylisting"
		description="Configure Rspamd greylisting to temporarily reject emails from unknown senders."
	/>

	{#if loading}
		<Skeleton class="h-48 w-full" />
		<Skeleton class="h-64 w-full" />
	{:else}
		<!-- Greylisting Configuration -->
		<Card.Root>
			<Card.Header>
				<Card.Title class="flex items-center gap-2">
					<Clock class="h-5 w-5" />
					Greylisting Configuration
				</Card.Title>
				<Card.Description>
					Greylisting temporarily rejects emails from unknown senders. Legitimate servers will
					retry delivery, while spammers typically do not.
				</Card.Description>
			</Card.Header>
			<Card.Content>
				<div class="space-y-6">
					<div class="flex items-center justify-between">
						<div class="space-y-0.5">
							<Label>Enable Greylisting</Label>
							<p class="text-sm text-muted-foreground">
								When enabled, first-time senders are temporarily rejected.
							</p>
						</div>
						<div class="flex items-center gap-3">
							<Badge variant={enabled ? 'default' : 'secondary'}>
								{enabled ? 'Enabled' : 'Disabled'}
							</Badge>
							<Switch checked={enabled} onCheckedChange={(v) => (enabled = v)} />
						</div>
					</div>

					<div class="grid gap-4 sm:grid-cols-2">
						<div class="space-y-2">
							<Label for="expire-hours">Expire Hours</Label>
							<Input
								id="expire-hours"
								type="number"
								min={1}
								max={168}
								value={String(expireHours)}
								oninput={(e) => (expireHours = parseInt(e.currentTarget.value) || 1)}
							/>
							<p class="text-xs text-muted-foreground">
								How long (in hours) before a greylisted entry expires.
							</p>
						</div>

						<div class="space-y-2">
							<Label for="timeout-minutes">Timeout Minutes</Label>
							<Input
								id="timeout-minutes"
								type="number"
								min={1}
								max={60}
								value={String(timeoutMinutes)}
								oninput={(e) => (timeoutMinutes = parseInt(e.currentTarget.value) || 5)}
							/>
							<p class="text-xs text-muted-foreground">
								Minimum minutes a sender must wait before retrying delivery.
							</p>
						</div>
					</div>

					<div class="flex justify-end">
						<Button onclick={saveConfig} disabled={savingConfig}>
							<Save class="mr-1.5 h-4 w-4" />
							{savingConfig ? 'Saving...' : 'Save Config'}
						</Button>
					</div>
				</div>
			</Card.Content>
		</Card.Root>

		<!-- Whitelist Section -->
		<Card.Root>
			<Card.Header>
				<Card.Title class="flex items-center gap-2">
					<ShieldCheck class="h-5 w-5" />
					Greylist Whitelist
				</Card.Title>
				<Card.Description>
					Whitelisted domains bypass greylisting and are always accepted immediately.
				</Card.Description>
			</Card.Header>
			<Card.Content>
				<!-- Add Domain Form -->
				<div class="flex flex-col gap-4 sm:flex-row sm:items-end mb-6">
					<div class="space-y-2 flex-1 max-w-sm">
						<Label for="whitelist-domain">Domain</Label>
						<Input
							id="whitelist-domain"
							placeholder="example.com"
							bind:value={newDomain}
							onkeydown={handleDomainKeydown}
						/>
					</div>
					<Button onclick={addDomain} disabled={addingDomain || !newDomain.trim()}>
						<Plus class="mr-1.5 h-4 w-4" />
						{addingDomain ? 'Adding...' : 'Add Domain'}
					</Button>
				</div>

				<!-- Whitelist Table -->
				{#if whitelist.length === 0}
					<EmptyState
						icon={ListFilter}
						title="No whitelisted domains"
						description="Add a domain above to bypass greylisting for trusted senders."
					/>
				{:else}
					<div class="rounded-md border overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Domain</Table.Head>
									<Table.Head>Created At</Table.Head>
									<Table.Head class="w-[80px]">Actions</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each whitelist as entry (entry.id)}
									<Table.Row>
										<Table.Cell class="font-mono text-sm font-medium">
											{entry.domain}
										</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground">
											{new Date(entry.created_at).toLocaleDateString()}
										</Table.Cell>
										<Table.Cell>
											<Button
												variant="ghost"
												size="icon"
												class="text-destructive"
												onclick={() => confirmDelete(entry)}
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
	{/if}
</div>

<ConfirmDialog
	bind:open={deleteOpen}
	title="Remove Whitelisted Domain"
	description="Are you sure you want to remove {deleteTarget?.domain ?? 'this domain'} from the greylist whitelist? Emails from this domain will be subject to greylisting again."
	confirmLabel="Remove"
	onConfirm={handleDelete}
/>
