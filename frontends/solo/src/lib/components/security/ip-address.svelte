<script lang="ts">
	// An IP address (or CIDR range) with its country's flag, and the name on
	// hover or shown with `showCountry`. The country comes from the panel's own
	// GeoIP lookup (ported from Amira Pro).
	import { geoip } from '$lib/stores/geoip.svelte';
	import CountryFlag from '$lib/components/analytics/country-flag.svelte';
	import { cn } from '$lib/utils';

	let {
		ip,
		showCountry = false,
		mono = true,
		class: className = ''
	}: { ip: string | null | undefined; showCountry?: boolean; mono?: boolean; class?: string } =
		$props();

	// A range is shown with the country of its first address.
	const lookup = $derived(ip ? ip.trim().split('/')[0] : '');
	const country = $derived(lookup ? geoip.country(lookup) : null);
</script>

{#if ip}
	<span class={cn('inline-flex min-w-0 items-center gap-1.5', className)} title={country?.name ?? undefined}>
		{#if country}
			<CountryFlag code={country.code} name={country.name} class="shrink-0 text-[1.05em]" />
		{:else if country === undefined}
			<span class="inline-block h-3 w-4 shrink-0 animate-pulse rounded-sm bg-muted"></span>
		{/if}
		<span class={cn('[overflow-wrap:anywhere]', mono && 'font-mono')}>{ip}</span>
		{#if showCountry && country}
			<span class="text-muted-foreground">· {country.name}</span>
		{/if}
	</span>
{/if}
