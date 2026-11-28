<script lang="ts">
	import { onMount } from 'svelte';
	import { Cloud, Info } from '@lucide/svelte';
	import {
		cloudflareZonesApi as cfApi,
		type CfZoneName,
		type CfZoneSuggestion
	} from '$lib/api/cloudflare';

	/**
	 * Cloudflare zone hints for the "Add domain" form: zones from the panel's
	 * tokens to build the name from, and what creating it will do in
	 * Cloudflare ("DNS will be created in Cloudflare zone X").
	 */
	let {
		domain = $bindable('')
	}: { domain: string } = $props();

	let zones = $state<CfZoneName[]>([]);
	let suggestion = $state<CfZoneSuggestion | null>(null);
	let timer: ReturnType<typeof setTimeout> | undefined;

	onMount(async () => {
		try {
			zones = await cfApi.zoneNames();
		} catch {
			zones = [];
		}
	});

	let typed = $derived(domain.trim().toLowerCase());
	let shown = $derived.by(() => {
		if (zones.length === 0) return [];
		const q = typed.includes('.') ? typed.split('.').slice(1).join('.') : typed;
		const list = q
			? zones.filter((z) => z.name.includes(q) || typed.endsWith(z.name) || z.name.startsWith(q))
			: zones;
		return list.slice(0, 8);
	});

	$effect(() => {
		const d = typed;
		clearTimeout(timer);
		suggestion = null;
		if (!d.includes('.') || d.endsWith('.')) return;
		timer = setTimeout(async () => {
			try {
				const s = await cfApi.zoneSuggestion(d);
				if (typed === d) suggestion = s;
			} catch {
				suggestion = null;
			}
		}, 400);
		return () => clearTimeout(timer);
	});

	function pick(zone: string) {
		const t = typed;
		if (!t || t === zone) domain = zone;
		else if (t.endsWith(`.${zone}`)) domain = t;
		else domain = `${t.split('.')[0]}.${zone}`;
	}
</script>

{#if shown.length}
	<div class="flex flex-wrap items-center gap-1.5 text-xs">
		<span class="text-muted-foreground">Cloudflare zones:</span>
		{#each shown as z (z.name)}
			<button
				type="button"
				class="rounded-full border px-2 py-0.5 hover:bg-accent {typed.endsWith(z.name) ? 'border-primary text-primary' : ''}"
				onclick={() => pick(z.name)}
				title="In your Cloudflare account"
			>
				{z.name}
			</button>
		{/each}
	</div>
{/if}
{#if suggestion?.message}
	<p class="flex items-start gap-1.5 text-xs {suggestion.zone ? 'text-sky-700 dark:text-sky-400' : 'text-muted-foreground'}">
		{#if suggestion.zone}<Cloud class="mt-0.5 h-3.5 w-3.5 shrink-0" />{:else}<Info class="mt-0.5 h-3.5 w-3.5 shrink-0" />{/if}
		<span>{suggestion.message}</span>
	</p>
{/if}
