<script lang="ts">
	// Every upload deploy of a site with its status and outcome. Polls while
	// a deploy is running. Same component as Amira Pro's.
	import { onDestroy, untrack } from 'svelte';
	import { deployApi, type SiteDeploy } from '$lib/api/deploy';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { relativeTime } from '$lib/utils/format';
	import Loader2 from '@lucide/svelte/icons/loader-circle';

	interface Props {
		domainId: string;
		/** Bump to force a reload (e.g. right after starting a deploy). */
		refreshKey?: number;
	}
	let { domainId, refreshKey = 0 }: Props = $props();

	let deploys = $state<SiteDeploy[]>([]);
	let loading = $state(true);
	let open = $state<string | null>(null);
	let timer: ReturnType<typeof setTimeout> | null = null;

	const TRIGGER: Record<string, string> = { upload: 'Upload', push: 'Git push', manual: 'Deploy now' };
	const TYPE: Record<string, string> = {
		static: 'Static',
		'static-build': 'Built',
		nodejs: 'Node.js',
		python: 'Python',
		php: 'PHP'
	};

	async function load() {
		try {
			deploys = await deployApi.history(domainId);
		} catch {
			// keep the previous list
		} finally {
			loading = false;
		}
		if (timer) clearTimeout(timer);
		if (deploys.some((d) => d.status === 'running')) timer = setTimeout(load, 4000);
	}

	// Runs when the site or refreshKey changes — and only then: reading
	// `deploys` here would make every load() re-run the effect (an endless
	// request loop that uses up the API rate limit).
	$effect(() => {
		void domainId;
		void refreshKey;
		untrack(() => (loading = deploys.length === 0));
		// A just-started deploy may not be listed yet; poll briefly anyway.
		const t = setTimeout(load, refreshKey ? 800 : 0);
		return () => clearTimeout(t);
	});

	onDestroy(() => {
		if (timer) clearTimeout(timer);
	});

	function tone(s: string) {
		return s === 'success'
			? 'border-green-600/30 bg-green-600/10 text-green-700 dark:text-green-400'
			: s === 'failed'
				? 'border-red-600/30 bg-red-600/10 text-red-700 dark:text-red-400'
				: 'border-amber-600/30 bg-amber-600/10 text-amber-700 dark:text-amber-400';
	}
</script>

{#if loading}
	<Skeleton class="h-24 w-full" />
{:else if deploys.length === 0}
	<p class="text-sm text-muted-foreground">No deploys yet for this site.</p>
{:else}
	<ul class="divide-y rounded-md border">
		{#each deploys as d (d.id)}
			<li class="p-3">
				<button class="flex w-full flex-wrap items-center gap-2 text-left" onclick={() => (open = open === d.id ? null : d.id)}>
					<Badge variant="outline" class={tone(d.status)}>
						{#if d.status === 'running'}<Loader2 class="mr-1 h-3 w-3 animate-spin" />{/if}{d.status}
					</Badge>
					<span class="text-sm font-medium">{TRIGGER[d.trigger] ?? d.trigger}</span>
					{#if d.commit_hash}<code class="text-xs text-muted-foreground">{d.commit_hash.slice(0, 7)}</code>{/if}
					{#if d.detected}<Badge variant="secondary">{TYPE[d.detected] ?? d.detected}</Badge>{/if}
					<span class="ml-auto text-xs text-muted-foreground">{relativeTime(d.started_at)}</span>
					{#if d.commit_message}<span class="w-full truncate text-sm text-muted-foreground">{d.commit_message}</span>{/if}
				</button>
				{#if open === d.id}
					<div class="mt-2 space-y-2 text-sm">
						{#if d.error}<pre class="max-h-64 overflow-auto rounded bg-destructive/10 p-2 text-[11px] leading-snug text-destructive">{d.error.replace(/^validation error: /i, '')}</pre>{/if}
						{#each d.notes ?? [] as n (n)}
							<pre class="whitespace-pre-wrap rounded bg-muted p-2 text-xs">{n}</pre>
						{/each}
						{#if d.status === 'running'}<p class="text-xs text-muted-foreground">Installing and building… this updates automatically.</p>{/if}
					</div>
				{/if}
			</li>
		{/each}
	</ul>
{/if}
