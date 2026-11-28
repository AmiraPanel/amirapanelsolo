<script lang="ts">
	// Security → PHP Hardening: per account, the websites' PHP cannot run
	// system commands (backend services::php_hardening). On by default; an
	// explicit "off" is kept. Solo runs one PHP-FPM pool per account, shared by
	// all of the account's websites, so one switch covers all its sites.
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { phpHardeningApi, type PhpHardeningAccount, type PhpHardeningOverview } from '$lib/api/php';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Switch } from '$lib/components/ui/switch';
	import * as Card from '$lib/components/ui/card';
	import * as Alert from '$lib/components/ui/alert';
	import { RefreshCw, ShieldCheck, TriangleAlert } from '@lucide/svelte';

	let loading = $state(true);
	let data = $state<PhpHardeningOverview | null>(null);
	let busy = $state<string | null>(null);
	let savingNew = $state(false);
	let hardeningAll = $state(false);

	// Switching off asks first.
	let confirmOpen = $state(false);
	let pending = $state<PhpHardeningAccount | null>(null);

	// Cancelled: reload so the switch shows the real (still hardened) state.
	$effect(() => {
		if (!confirmOpen && pending) {
			pending = null;
			load();
		}
	});

	let notHardened = $derived((data?.accounts ?? []).filter((a) => !a.php_hardened));

	async function load() {
		loading = true;
		try {
			data = await phpHardeningApi.overview();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load PHP hardening');
		} finally {
			loading = false;
		}
	}

	onMount(load);

	async function apply(account: PhpHardeningAccount, on: boolean) {
		busy = account.account_id;
		try {
			const res = await phpHardeningApi.set(account.account_id, on);
			toast.success(res.message);
			await load();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to change PHP hardening');
		} finally {
			busy = null;
		}
	}

	function toggle(account: PhpHardeningAccount, on: boolean) {
		if (on) {
			apply(account, true);
		} else {
			pending = account;
			confirmOpen = true;
		}
	}

	async function confirmOff() {
		const account = pending;
		confirmOpen = false;
		pending = null;
		if (account) await apply(account, false);
	}

	async function hardenAll() {
		hardeningAll = true;
		try {
			for (const a of notHardened) {
				await phpHardeningApi.set(a.account_id, true);
			}
			toast.success('Every account is hardened');
			await load();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to harden every account');
			await load();
		} finally {
			hardeningAll = false;
		}
	}

	async function setNewAccounts(on: boolean) {
		savingNew = true;
		try {
			await phpHardeningApi.setNewAccounts(on);
			if (data) data = { ...data, harden_new_accounts: on };
			toast.success(on ? 'New accounts start hardened' : 'New accounts start without hardening');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to save the setting');
		} finally {
			savingNew = false;
		}
	}
</script>

<svelte:head><title>{pageTitle('PHP Hardening', $branding.panel_name)}</title></svelte:head>

<div class="space-y-6">
	<PageHeader
		title="PHP Hardening"
		description="Websites' PHP cannot run system commands, so an uploaded web shell can do far less."
	>
		{#snippet actions()}
			<Button variant="outline" onclick={load} disabled={loading}>
				<RefreshCw class="mr-2 h-4 w-4 {loading ? 'animate-spin' : ''}" />Refresh
			</Button>
		{/snippet}
	</PageHeader>

	<Alert.Root>
		<ShieldCheck class="h-4 w-4" />
		<Alert.Title>On by default</Alert.Title>
		<Alert.Description>
			With hardening on, these PHP functions are disabled for the account's websites:
			<span class="break-all font-mono text-xs">{(data?.disabled_functions ?? []).join(', ') || '…'}</span>.
			File access is limited to the account's home either way. WP-CLI, Composer, Artisan and cron
			jobs run from the command line are not affected. Switch it off only for an account whose
			application needs these functions from the web (some backup or PDF plugins). All websites of
			an account share its PHP processes, so the switch covers all of them.
		</Alert.Description>
	</Alert.Root>

	<Card.Root>
		<Card.Header>
			<div class="flex flex-wrap items-start justify-between gap-3">
				<div class="min-w-0">
					<Card.Title>Accounts</Card.Title>
					<Card.Description>Each switch covers the websites listed under the account.</Card.Description>
				</div>
				{#if notHardened.length > 1}
					<Button size="sm" onclick={hardenAll} disabled={hardeningAll || busy !== null}>
						<ShieldCheck class="mr-2 h-4 w-4" />
						{hardeningAll ? 'Hardening…' : `Harden all ${notHardened.length}`}
					</Button>
				{/if}
			</div>
		</Card.Header>
		<Card.Content>
			{#if loading && !data}
				<Skeleton class="h-16 w-full" />
			{:else if !data || data.accounts.length === 0}
				<p class="text-sm text-muted-foreground">No accounts with websites.</p>
			{:else}
				<ul class="divide-y rounded-md border">
					{#each data.accounts as a (a.account_id)}
						<li class="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between">
							<div class="min-w-0">
								<p class="break-all font-medium">{a.username}</p>
								<p class="break-all text-xs text-muted-foreground">Linux user {a.system_username}</p>
								{#if a.sites && a.sites.length > 0}
									<div class="mt-1.5 flex flex-wrap gap-1">
										{#each a.sites.slice(0, 8) as site (site)}
											<Badge variant="secondary" class="max-w-full break-all text-xs font-normal">{site}</Badge>
										{/each}
										{#if a.sites.length > 8}
											<Badge variant="secondary" class="text-xs font-normal">+{a.sites.length - 8} more</Badge>
										{/if}
									</div>
								{:else}
									<p class="mt-1 text-xs text-muted-foreground">No websites yet.</p>
								{/if}
							</div>
							<div class="flex shrink-0 items-center gap-3">
								{#if a.php_hardened}
									<Badge variant="outline" class="border-green-600/30 bg-green-600/10 text-green-700 dark:text-green-400">Hardened</Badge>
								{:else}
									<Badge variant="outline" class="border-amber-600/30 bg-amber-600/10 text-amber-700 dark:text-amber-400">
										<TriangleAlert class="mr-1 h-3 w-3" />Off (your choice)
									</Badge>
								{/if}
								<Switch
									checked={a.php_hardened}
									disabled={busy !== null || hardeningAll}
									onCheckedChange={(v) => toggle(a, v)}
									aria-label="PHP hardening for {a.username}"
								/>
							</div>
						</li>
					{/each}
				</ul>
			{/if}
		</Card.Content>
	</Card.Root>

	<Card.Root>
		<Card.Content class="flex flex-col gap-3 pt-6 sm:flex-row sm:items-center sm:justify-between">
			<div class="min-w-0">
				<p class="font-medium">Harden new accounts</p>
				<p class="text-sm text-muted-foreground">
					An account created later starts with PHP hardening on. Existing accounts keep their setting.
				</p>
			</div>
			<Switch
				checked={data?.harden_new_accounts ?? true}
				disabled={!data || savingNew}
				onCheckedChange={(v) => setNewAccounts(v)}
				aria-label="Harden new accounts"
			/>
		</Card.Content>
	</Card.Root>
</div>

<ConfirmDialog
	bind:open={confirmOpen}
	title="Switch PHP hardening off?"
	description={pending
		? `${pending.username}'s websites${pending.sites && pending.sites.length > 0 ? ` (${pending.sites.join(', ')})` : ''} could run system commands from PHP again. A web shell planted on one of them could then run commands too.`
		: ''}
	confirmLabel="Switch off"
	onConfirm={confirmOff}
/>
