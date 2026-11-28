<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { Globe, Trash2, Plus, Search, ShieldBan } from '@lucide/svelte';
	import {
		emailAdminApi,
		type CountryFilter,
		type CountryCode
	} from '$lib/api/email-admin';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Select from '$lib/components/ui/select';

	let loading = $state(true);
	let filters = $state<CountryFilter[]>([]);
	let countryCodes = $state<CountryCode[]>([]);
	let selectedCountry = $state<string>('');
	let adding = $state(false);
	let countrySearch = $state('');

	// Delete confirmation
	let deleteOpen = $state(false);
	let deleteTarget = $state<CountryFilter | null>(null);

	let filteredCountries = $derived.by(() => {
		const blocked = new Set(filters.map((f) => f.country_code));
		let available = countryCodes.filter((c) => !blocked.has(c.code));
		if (countrySearch.trim()) {
			const q = countrySearch.toLowerCase();
			available = available.filter(
				(c) => c.name.toLowerCase().includes(q) || c.code.toLowerCase().includes(q)
			);
		}
		return available;
	});

	let selectedCountryName = $derived(
		countryCodes.find((c) => c.code === selectedCountry)?.name ?? ''
	);

	onMount(async () => {
		try {
			const [filtersData, codesData] = await Promise.all([
				emailAdminApi.listCountryFilters(),
				emailAdminApi.getCountryCodes()
			]);
			filters = filtersData;
			countryCodes = codesData;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load country filters');
		} finally {
			loading = false;
		}
	});

	async function handleAdd() {
		if (!selectedCountry || !selectedCountryName) {
			toast.error('Please select a country');
			return;
		}
		adding = true;
		try {
			const created = await emailAdminApi.createCountryFilter({
				country_code: selectedCountry,
				country_name: selectedCountryName
			});
			filters = [created, ...filters];
			selectedCountry = '';
			countrySearch = '';
			toast.success(`Blocked emails from ${created.country_name}`);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to add country filter');
		} finally {
			adding = false;
		}
	}

	function confirmDelete(filter: CountryFilter) {
		deleteTarget = filter;
		deleteOpen = true;
	}

	async function handleDelete() {
		if (!deleteTarget) return;
		try {
			await emailAdminApi.deleteCountryFilter(deleteTarget.id);
			filters = filters.filter((f) => f.id !== deleteTarget!.id);
			toast.success(`Removed block for ${deleteTarget.country_name}`);
			deleteTarget = null;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete filter');
		}
	}
</script>

<svelte:head>
	<title>Country Filters - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Country Filters"
		description="Block incoming emails by country of origin via Rspamd GeoIP."
	/>

	{#if loading}
		<Skeleton class="h-32 w-full" />
		<Skeleton class="h-64 w-full" />
	{:else}
		<!-- Add Country Filter -->
		<Card.Root>
			<Card.Header>
				<Card.Title>Block a Country</Card.Title>
				<Card.Description>
					Select a country to block all incoming email originating from that country.
				</Card.Description>
			</Card.Header>
			<Card.Content>
				<div class="flex flex-col gap-4 sm:flex-row sm:items-end">
					<div class="space-y-2 flex-1 max-w-sm">
						<Label>Country</Label>
						<Select.Root
							type="single"
							value={selectedCountry}
							onValueChange={(v) => (selectedCountry = v)}
						>
							<Select.Trigger class="w-full">
								{selectedCountryName
									? `${selectedCountry} - ${selectedCountryName}`
									: 'Select a country'}
							</Select.Trigger>
							<Select.Content class="max-h-60">
								<div class="px-2 pb-2">
									<Input
										placeholder="Search countries..."
										value={countrySearch}
										oninput={(e) => (countrySearch = e.currentTarget.value)}
										class="h-8"
									/>
								</div>
								{#each filteredCountries as country (country.code)}
									<Select.Item value={country.code} label="{country.code} - {country.name}">
										{country.code} - {country.name}
									</Select.Item>
								{:else}
									<p class="py-2 text-center text-sm text-muted-foreground">
										No countries found
									</p>
								{/each}
							</Select.Content>
						</Select.Root>
					</div>
					<Button onclick={handleAdd} disabled={adding || !selectedCountry}>
						<Plus class="mr-1.5 h-4 w-4" />
						{adding ? 'Adding...' : 'Block Country'}
					</Button>
				</div>
			</Card.Content>
		</Card.Root>

		<!-- Blocked Countries Table -->
		{#if filters.length === 0}
			<EmptyState
				icon={Globe}
				title="No country filters"
				description="No countries are currently blocked. Add a country above to start filtering."
			/>
		{:else}
			<Card.Root>
				<Card.Header>
					<Card.Title>
						{filters.length} blocked countr{filters.length !== 1 ? 'ies' : 'y'}
					</Card.Title>
				</Card.Header>
				<Card.Content>
					<div class="rounded-md border overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Country Code</Table.Head>
									<Table.Head>Country Name</Table.Head>
									<Table.Head>Created</Table.Head>
									<Table.Head class="w-[80px]">Actions</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each filters as filter (filter.id)}
									<Table.Row>
										<Table.Cell class="font-mono text-sm font-medium">
											{filter.country_code}
										</Table.Cell>
										<Table.Cell class="text-sm">{filter.country_name}</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground">
											{new Date(filter.created_at).toLocaleDateString()}
										</Table.Cell>
										<Table.Cell>
											<Button
												variant="ghost"
												size="icon"
												class="text-destructive"
												onclick={() => confirmDelete(filter)}
											>
												<Trash2 class="h-4 w-4" />
											</Button>
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
				</Card.Content>
			</Card.Root>
		{/if}
	{/if}
</div>

<ConfirmDialog
	bind:open={deleteOpen}
	title="Remove Country Filter"
	description="Are you sure you want to unblock {deleteTarget?.country_name ?? 'this country'}? Emails from this country will no longer be filtered."
	confirmLabel="Remove"
	onConfirm={handleDelete}
/>
