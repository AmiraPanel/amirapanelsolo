<script lang="ts">
	// Plugins or themes of one WordPress site: search, multi-select, bulk
	// actions, "Update all", per-row menu. Shared by the Plugins and Themes
	// tabs of the WP Toolkit page.
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		ArrowUpCircle,
		CircleAlert,
		EllipsisVertical,
		Loader2,
		Play,
		Puzzle,
		Palette,
		RefreshCw,
		Square,
		Trash2
	} from '@lucide/svelte';
	import { wordpressApi } from '$lib/api/wordpress';
	import type { WpActionResult, WpPlugin, WpPluginAction } from '$lib/types';
	import SearchInput from '$lib/components/common/search-input.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Checkbox } from '$lib/components/ui/checkbox';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as DropdownMenu from '$lib/components/ui/dropdown-menu';

	interface Props {
		wpId: string;
		kind: 'plugins' | 'themes';
		/** A toolkit job is running on this site: block changes. */
		locked?: boolean;
		/** Called after anything changed (refreshes the dashboard counts). */
		onChanged?: () => void;
	}

	let { wpId, kind, locked = false, onChanged }: Props = $props();

	let isThemes = $derived(kind === 'themes');
	let noun = $derived(isThemes ? 'theme' : 'plugin');
	let nounPlural = $derived(isThemes ? 'themes' : 'plugins');

	let items = $state<WpPlugin[]>([]);
	let loading = $state(true);
	let loadError = $state<string | null>(null);
	let search = $state('');
	let selected = $state<Set<string>>(new Set());
	/** Items the last action failed on, with the reason. */
	let failures = $state<Map<string, string>>(new Map());
	let busy = $state(false);
	/** Rows an action is running on (per-row spinner). */
	let busyNames = $state<Set<string>>(new Set());

	let deleteOpen = $state(false);
	let pendingDelete = $state<string[]>([]);

	let filtered = $derived.by(() => {
		const q = search.trim().toLowerCase();
		if (!q) return items;
		return items.filter(
			(i) => i.name.toLowerCase().includes(q) || (i.title ?? '').toLowerCase().includes(q)
		);
	});
	let updatesAvailable = $derived(items.filter((i) => i.update === 'available'));
	let selectedItems = $derived(items.filter((i) => selected.has(i.name)));
	let allSelected = $derived(filtered.length > 0 && filtered.every((i) => selected.has(i.name)));
	let someSelected = $derived(!allSelected && filtered.some((i) => selected.has(i.name)));

	function title(i: WpPlugin): string {
		return i.title || i.name;
	}

	/** Active themes (and the parent of an active child theme) can't be deleted. */
	function canDelete(i: WpPlugin): boolean {
		if (isThemes) return i.status !== 'active' && i.status !== 'parent';
		return i.status !== 'must-use' && i.status !== 'dropin';
	}

	function canToggle(i: WpPlugin): boolean {
		return i.status !== 'must-use' && i.status !== 'dropin';
	}

	function isActive(i: WpPlugin): boolean {
		return i.status === 'active' || i.status === 'active-network';
	}

	function statusLabel(status: WpPlugin['status']): string {
		switch (status) {
			case 'active':
				return 'Active';
			case 'inactive':
				return 'Inactive';
			case 'must-use':
				return 'Must-use';
			case 'dropin':
				return 'Drop-in';
			case 'parent':
				return 'Parent theme';
			case 'active-network':
				return 'Network active';
			default:
				return status;
		}
	}

	function statusClass(status: WpPlugin['status']): string {
		if (status === 'active' || status === 'active-network')
			return 'border-green-600/30 bg-green-600/10 text-green-700 dark:text-green-400';
		if (status === 'parent')
			return 'border-blue-600/30 bg-blue-600/10 text-blue-700 dark:text-blue-400';
		return 'text-muted-foreground';
	}

	async function load() {
		loading = true;
		loadError = null;
		try {
			items = isThemes ? await wordpressApi.themes(wpId) : await wordpressApi.plugins(wpId);
			// Drop selections of items that no longer exist.
			const names = new Set(items.map((i) => i.name));
			selected = new Set([...selected].filter((n) => names.has(n)));
		} catch (err) {
			loadError = err instanceof Error ? err.message : `Failed to load ${nounPlural}`;
			toast.error(loadError);
		} finally {
			loading = false;
		}
	}

	onMount(load);

	function toggleOne(name: string, on: boolean) {
		const next = new Set(selected);
		if (on) next.add(name);
		else next.delete(name);
		selected = next;
	}

	function toggleAll(on: boolean) {
		const next = new Set(selected);
		for (const i of filtered) {
			if (on) next.add(i.name);
			else next.delete(i.name);
		}
		selected = next;
	}

	const pastTense: Record<WpPluginAction, string> = {
		activate: 'activated',
		deactivate: 'deactivated',
		update: 'updated',
		delete: 'deleted'
	};

	function report(action: WpPluginAction, results: WpActionResult[]) {
		const ok = results.filter((r) => r.ok);
		const bad = results.filter((r) => !r.ok);
		const next = new Map(failures);
		for (const r of ok) next.delete(r.name);
		for (const r of bad) next.set(r.name, r.error ?? 'Failed');
		failures = next;

		const label = (n: number) => `${n} ${n === 1 ? noun : nounPlural}`;
		if (results.length === 0) {
			toast.info(action === 'update' ? `All ${nounPlural} are up to date` : 'Nothing to do');
		} else if (bad.length === 0) {
			toast.success(`${label(ok.length)} ${pastTense[action]}`);
		} else if (ok.length === 0) {
			toast.error(
				bad.length === 1
					? `Could not ${action} ${bad[0].name}: ${bad[0].error ?? 'failed'}`
					: `Could not ${action} ${label(bad.length)}. See the marked rows.`
			);
		} else {
			toast.warning(
				`${label(ok.length)} ${pastTense[action]}, ${bad.length} failed. See the marked rows.`
			);
		}
	}

	async function run(action: WpPluginAction, names: string[]) {
		if (names.length === 0 || busy) return;
		busy = true;
		busyNames = new Set(names);
		try {
			const res = isThemes
				? await wordpressApi.themeAction(wpId, action as 'activate' | 'update' | 'delete', names)
				: await wordpressApi.pluginAction(wpId, action, names);
			report(action, res.results);
			if (action === 'delete') {
				const okNames = new Set(res.results.filter((r) => r.ok).map((r) => r.name));
				selected = new Set([...selected].filter((n) => !okNames.has(n)));
			}
			await load();
			onChanged?.();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : `Failed to ${action} ${nounPlural}`);
		} finally {
			busy = false;
			busyNames = new Set();
		}
	}

	async function updateAll() {
		if (busy) return;
		updatingAll = true;
		try {
			if (isThemes) await run('update', updatesAvailable.map((i) => i.name));
			else await updateAllPlugins();
		} finally {
			updatingAll = false;
		}
	}

	async function updateAllPlugins() {
		busy = true;
		busyNames = new Set(updatesAvailable.map((i) => i.name));
		try {
			const res = await wordpressApi.pluginsUpdateAll(wpId);
			report('update', res.results);
			await load();
			onChanged?.();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update plugins');
		} finally {
			busy = false;
			busyNames = new Set();
		}
	}

	function askDelete(names: string[]) {
		if (names.length === 0) return;
		pendingDelete = names;
		deleteOpen = true;
	}

	async function confirmDelete() {
		await run('delete', pendingDelete);
		pendingDelete = [];
	}

	// Bulk-bar eligibility
	let bulkDeletable = $derived(selectedItems.filter(canDelete).map((i) => i.name));
	let bulkUpdatable = $derived(
		selectedItems.filter((i) => i.update === 'available').map((i) => i.name)
	);
	let bulkActivatable = $derived(
		selectedItems.filter((i) => canToggle(i) && !isActive(i)).map((i) => i.name)
	);
	let bulkDeactivatable = $derived(
		selectedItems.filter((i) => canToggle(i) && isActive(i)).map((i) => i.name)
	);
	let disabled = $derived(locked || busy);

	let deleteName = $derived.by(() => {
		const found = items.find((i) => i.name === pendingDelete[0]);
		return found ? title(found) : (pendingDelete[0] ?? '');
	});
	let updatingAll = $state(false);

	let deleteDescription = $derived(
		pendingDelete.length === 1
			? `Delete the ${noun} "${deleteName}"? Its files are removed from the site. This cannot be undone.`
			: `Delete ${pendingDelete.length} ${nounPlural}? Their files are removed from the site. This cannot be undone.`
	);
</script>

<Card.Root>
	<Card.Header class="flex flex-col gap-3 space-y-0 sm:flex-row sm:items-start sm:justify-between">
		<div class="space-y-1.5">
			<Card.Title class="capitalize">{nounPlural}</Card.Title>
			<Card.Description>
				{#if isThemes}
					The look of your site. Only one theme can be active at a time.
				{:else}
					Add-ons that extend your site. Keep them updated to stay secure.
				{/if}
			</Card.Description>
		</div>
		<div class="flex shrink-0 gap-2">
			<Button variant="outline" size="icon" onclick={load} disabled={loading || busy} aria-label="Refresh">
				<RefreshCw class="h-4 w-4 {loading ? 'animate-spin' : ''}" />
			</Button>
			<Button onclick={updateAll} disabled={disabled || updatesAvailable.length === 0}>
				{#if updatingAll}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{:else}
					<ArrowUpCircle class="mr-2 h-4 w-4" />
				{/if}
				Update all{updatesAvailable.length > 0 ? ` (${updatesAvailable.length})` : ''}
			</Button>
		</div>
	</Card.Header>
	<Card.Content class="space-y-4">
		<div class="flex flex-col gap-3 sm:flex-row sm:items-center">
			<div class="w-full sm:max-w-xs">
				<SearchInput bind:value={search} placeholder="Search {nounPlural}…" />
			</div>
			{#if selected.size > 0}
				<div
					class="flex flex-wrap items-center gap-2 rounded-md border bg-muted/40 px-3 py-1.5 text-sm"
					role="toolbar"
					aria-label="Actions for selected {nounPlural}"
				>
					<span class="mr-1 font-medium">{selected.size} selected</span>
					{#if isThemes}
						<Button
							size="sm"
							variant="outline"
							disabled={disabled || selectedItems.length !== 1 || bulkActivatable.length !== 1}
							title={selectedItems.length !== 1 ? 'Select exactly one theme to activate it' : undefined}
							onclick={() => run('activate', bulkActivatable)}
						>
							<Play class="mr-1 h-3.5 w-3.5" />Activate
						</Button>
					{:else}
						<Button size="sm" variant="outline" disabled={disabled || bulkActivatable.length === 0} onclick={() => run('activate', bulkActivatable)}>
							<Play class="mr-1 h-3.5 w-3.5" />Activate
						</Button>
						<Button size="sm" variant="outline" disabled={disabled || bulkDeactivatable.length === 0} onclick={() => run('deactivate', bulkDeactivatable)}>
							<Square class="mr-1 h-3.5 w-3.5" />Deactivate
						</Button>
					{/if}
					<Button size="sm" variant="outline" disabled={disabled || bulkUpdatable.length === 0} onclick={() => run('update', bulkUpdatable)}>
						<ArrowUpCircle class="mr-1 h-3.5 w-3.5" />Update
					</Button>
					<Button
						size="sm"
						variant="outline"
						class="text-destructive hover:text-destructive"
						disabled={disabled || bulkDeletable.length === 0}
						onclick={() => askDelete(bulkDeletable)}
					>
						<Trash2 class="mr-1 h-3.5 w-3.5" />Delete
					</Button>
					<Button size="sm" variant="ghost" onclick={() => (selected = new Set())}>Clear</Button>
				</div>
			{/if}
		</div>

		{#if loading && items.length === 0}
			<div class="space-y-2">
				<Skeleton class="h-10 w-full" />
				<Skeleton class="h-10 w-full" />
				<Skeleton class="h-10 w-full" />
			</div>
		{:else if loadError && items.length === 0}
			<div class="flex flex-col items-center gap-2 py-10 text-center">
				<CircleAlert class="h-10 w-10 text-muted-foreground" />
				<p class="font-medium">Could not load {nounPlural}</p>
				<p class="max-w-md text-sm text-muted-foreground">{loadError}</p>
				<Button class="mt-2" variant="outline" onclick={load}>Try again</Button>
			</div>
		{:else if items.length === 0}
			<div class="flex flex-col items-center gap-2 py-10 text-center">
				{#if isThemes}
					<Palette class="h-10 w-10 text-muted-foreground" />
				{:else}
					<Puzzle class="h-10 w-10 text-muted-foreground" />
				{/if}
				<p class="font-medium">No {nounPlural} installed</p>
				<p class="max-w-md text-sm text-muted-foreground">
					Add {nounPlural} from inside WordPress (use the "Log in" button above).
				</p>
			</div>
		{:else}
			<div class="overflow-x-auto rounded-md border">
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head class="w-10">
								<Checkbox
									checked={allSelected}
									indeterminate={someSelected}
									onCheckedChange={(v) => toggleAll(v === true)}
									aria-label="Select all {nounPlural}"
								/>
							</Table.Head>
							<Table.Head class="capitalize">{noun}</Table.Head>
							<Table.Head>Status</Table.Head>
							<Table.Head>Version</Table.Head>
							<Table.Head class="w-12 text-right"><span class="sr-only">Actions</span></Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each filtered as item (item.name)}
							{@const failure = failures.get(item.name)}
							<Table.Row data-state={selected.has(item.name) ? 'selected' : undefined}>
								<Table.Cell>
									<Checkbox
										checked={selected.has(item.name)}
										onCheckedChange={(v) => toggleOne(item.name, v === true)}
										aria-label="Select {title(item)}"
									/>
								</Table.Cell>
								<Table.Cell>
									<div class="flex items-center gap-2">
										{#if busyNames.has(item.name)}
											<Loader2 class="h-3.5 w-3.5 shrink-0 animate-spin text-muted-foreground" />
										{/if}
										<div class="min-w-0">
											<p class="truncate font-medium">{title(item)}</p>
											<p class="truncate font-mono text-xs text-muted-foreground">{item.name}</p>
										</div>
									</div>
									{#if failure}
										<p class="mt-1 flex items-start gap-1 text-xs text-destructive">
											<CircleAlert class="mt-0.5 h-3 w-3 shrink-0" />
											<span>{failure}</span>
										</p>
									{/if}
								</Table.Cell>
								<Table.Cell>
									<Badge variant="outline" class={statusClass(item.status)}>{statusLabel(item.status)}</Badge>
								</Table.Cell>
								<Table.Cell>
									<div class="flex flex-wrap items-center gap-2">
										<span class="font-mono text-sm text-muted-foreground">{item.version || '—'}</span>
										{#if item.update === 'available'}
											<Badge variant="outline" class="border-amber-600/30 bg-amber-600/10 text-amber-700 dark:text-amber-400">
												Update to {item.update_version ?? 'latest'}
											</Badge>
										{/if}
									</div>
								</Table.Cell>
								<Table.Cell class="text-right">
									<DropdownMenu.Root>
										<DropdownMenu.Trigger>
											{#snippet child({ props })}
												<Button {...props} variant="ghost" size="icon-sm" aria-label="Actions for {title(item)}" disabled={disabled}>
													<EllipsisVertical class="h-4 w-4" />
												</Button>
											{/snippet}
										</DropdownMenu.Trigger>
										<DropdownMenu.Content align="end">
											{#if isThemes}
												<DropdownMenu.Item disabled={isActive(item)} onclick={() => run('activate', [item.name])}>
													<Play class="mr-2 h-4 w-4" />Activate
												</DropdownMenu.Item>
											{:else if isActive(item)}
												<DropdownMenu.Item disabled={!canToggle(item) || item.status === 'active-network'} onclick={() => run('deactivate', [item.name])}>
													<Square class="mr-2 h-4 w-4" />Deactivate
												</DropdownMenu.Item>
											{:else}
												<DropdownMenu.Item disabled={!canToggle(item)} onclick={() => run('activate', [item.name])}>
													<Play class="mr-2 h-4 w-4" />Activate
												</DropdownMenu.Item>
											{/if}
											<DropdownMenu.Item disabled={item.update !== 'available'} onclick={() => run('update', [item.name])}>
												<ArrowUpCircle class="mr-2 h-4 w-4" />
												{item.update === 'available' ? `Update to ${item.update_version ?? 'latest'}` : 'Up to date'}
											</DropdownMenu.Item>
											<DropdownMenu.Separator />
											<DropdownMenu.Item variant="destructive" disabled={!canDelete(item)} onclick={() => askDelete([item.name])}>
												<Trash2 class="mr-2 h-4 w-4" />
												{#if isThemes && !canDelete(item)}
													Delete (in use)
												{:else}
													Delete
												{/if}
											</DropdownMenu.Item>
										</DropdownMenu.Content>
									</DropdownMenu.Root>
								</Table.Cell>
							</Table.Row>
						{:else}
							<Table.Row>
								<Table.Cell colspan={5} class="py-8 text-center text-sm text-muted-foreground">
									No {nounPlural} match "{search}".
								</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			</div>
			<p class="text-xs text-muted-foreground">
				{items.length} {items.length === 1 ? noun : nounPlural} installed{updatesAvailable.length > 0 ? `, ${updatesAvailable.length} with an update available` : ''}.
				{#if isThemes}The active theme (and its parent theme) cannot be deleted.{/if}
			</p>
		{/if}
	</Card.Content>
</Card.Root>

<ConfirmDialog
	bind:open={deleteOpen}
	title={pendingDelete.length === 1 ? `Delete ${noun}?` : `Delete ${pendingDelete.length} ${nounPlural}?`}
	description={deleteDescription}
	confirmLabel="Delete"
	onConfirm={confirmDelete}
/>
