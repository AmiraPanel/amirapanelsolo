<script lang="ts">
	import { Info, TriangleAlert } from '@lucide/svelte';
	import { getWebServer, WEB_SERVER_EVENT, type WebServerInfo } from '$lib/stores/web-server';

	interface Props {
		/** `blocklists`: the IP Blocklist page; `rules`: Bot Protection's rules. */
		page: 'blocklists' | 'rules';
		/** Bumped by the page after a change: the note is asked again. */
		refreshKey?: number;
		/** Only the notice that MiraServe could not be asked (a page header). */
		probeOnly?: boolean;
		/** The page header shows the probe notice already. */
		hideProbe?: boolean;
	}

	let { page, refreshKey = 0, probeOnly = false, hideProbe = false }: Props = $props();
	let info = $state<WebServerInfo | null>(null);
	const notEnforced = $derived((info?.rules_not_enforced ?? []).filter((r) => !r.shadowed_by_allow));
	const letThrough = $derived((info?.rules_not_enforced ?? []).filter((r) => r.shadowed_by_allow));

	$effect(() => {
		void refreshKey;
		getWebServer(true).then((i) => (info = i));
	});

	// Any fresher answer read elsewhere on the page (a tab asked again after
	// a change): this note follows it without a reload.
	$effect(() => {
		const onInfo = (e: Event) => {
			const detail = (e as CustomEvent<WebServerInfo>).detail;
			if (detail) info = detail;
		};
		window.addEventListener(WEB_SERVER_EVENT, onInfo);
		return () => window.removeEventListener(WEB_SERVER_EVENT, onInfo);
	});
</script>

<!-- What MiraServe enforces of these settings (nothing on Nginx). -->
{#if info && info.server === 'miraserve'}
	{#if info.probe_failed && hideProbe}
		<!-- (Said by the page header.) -->
	{:else if info.probe_failed}
		<div class="flex items-start gap-2 rounded-md border border-amber-500/50 p-3 text-sm">
			<TriangleAlert class="mt-0.5 size-4 shrink-0 text-amber-500" />
			<p class="text-muted-foreground">
				The panel could not ask MiraServe what it supports (is the temporary folder full?).
				No web server change is written until it answers (asked every minute); then the kept
				removals are applied and new {page === 'blocklists' ? 'lists' : 'rules'} can be added
				again.
			</p>
		</div>
	{:else if probeOnly}
		<!-- (The rest is shown where the rules are.) -->
	{:else if info.address_lists}
		<div class="flex items-start gap-2 rounded-md border p-3 text-sm">
			<Info class="mt-0.5 size-4 shrink-0 text-blue-500" />
			<p class="text-muted-foreground">
				{#if page === 'blocklists'}
					MiraServe enforces the active lists as address lists on every hosted website (never on the
					panel or webmail). Server addresses, private ranges and the allowlists are never blocked.
				{:else}
					MiraServe enforces address rules as address lists, and User-Agent, Referer and path
					"block" rules as refusal rules (403) of every hosted website (never the panel or webmail).
					"Allow" rules can only name addresses, for every website, and must come before any block
					rule covering the same addresses; a path rule matches the path without the query string.
				{/if}
			</p>
		</div>
		{#if page === 'rules' && notEnforced.length > 0}
			<div class="flex items-start gap-2 rounded-md border border-amber-500/50 p-3 text-sm">
				<TriangleAlert class="mt-0.5 size-4 shrink-0 text-amber-500" />
				<div>
					<p class="font-medium">Not enforced with MiraServe:</p>
					<ul class="text-muted-foreground mt-1 list-disc pl-5">
						{#each notEnforced as r, i (i)}
							<li>{r.name}: {r.reason}</li>
						{/each}
					</ul>
				</div>
			</div>
		{/if}
		{#if page === 'rules' && letThrough.length > 0}
			<div class="rounded-md border p-3 text-sm">
				<p class="font-medium">Let through by an earlier "allow" rule (as on Nginx):</p>
				<ul class="text-muted-foreground mt-1 list-disc pl-5">
					{#each letThrough as r, i (i)}
						<li>{r.name}: {r.reason}</li>
					{/each}
				</ul>
			</div>
		{/if}
	{:else if info.blocklists_read_only && page === 'blocklists'}
		<div class="flex items-start gap-2 rounded-md border border-amber-500/50 p-3 text-sm">
			<TriangleAlert class="mt-0.5 size-4 shrink-0 text-amber-500" />
			<p class="text-muted-foreground">
				This MiraServe enforces the lists that are on. Switching a list off or deleting it works;
				adding, changing, switching on or refreshing one needs MiraServe 0.1.11 or later
				(installed with the next panel upgrade), or Nginx.
			</p>
		</div>
	{/if}
{/if}
