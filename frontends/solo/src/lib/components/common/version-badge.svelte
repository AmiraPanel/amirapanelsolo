<script lang="ts">
	// Header version indicator for the admin (like Pro's): "v1.15.0", or
	// "v1.15.0 → 1.16.0" with a dot when an update was detected. The popover
	// checks for updates and shows the upgrade command (Solo upgrades over SSH).
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { updatesApi } from '$lib/api/updates';
	import * as Popover from '$lib/components/ui/popover';
	import { Button } from '$lib/components/ui/button';
	import RefreshCw from '@lucide/svelte/icons/refresh-cw';
	import Loader2 from '@lucide/svelte/icons/loader-circle';

	let current = $state<string | null>(null);
	let latest = $state<{ version: string; notes: string | null } | null>(null);
	let checking = $state(false);
	let open = $state(false);

	function newer(a: string, b: string): boolean {
		const pa = a.split('.').map((n) => parseInt(n, 10) || 0);
		const pb = b.split('.').map((n) => parseInt(n, 10) || 0);
		for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
			if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) > (pb[i] ?? 0);
		}
		return false;
	}

	async function load() {
		try {
			const [cur, list] = await Promise.all([updatesApi.current(), updatesApi.list()]);
			current = cur.version;
			const best = list.filter((u) => newer(u.version, cur.version)).sort((x, y) => (newer(x.version, y.version) ? -1 : 1))[0];
			latest = best ? { version: best.version, notes: best.release_notes } : null;
		} catch {
			current = null;
		}
	}

	async function check() {
		checking = true;
		try {
			await updatesApi.check();
			await load();
			if (!latest) toast.success('You are running the latest version');
		} catch (err) {
			toast.error('Could not check for updates', { description: err instanceof Error ? err.message : 'Unknown error' });
		} finally {
			checking = false;
		}
	}

	onMount(load);
</script>

{#if current}
	<Popover.Root bind:open>
		<Popover.Trigger>
			{#snippet child({ props })}
				<button
					{...props}
					class="inline-flex h-8 items-center gap-1.5 rounded-md px-2 text-xs font-medium tabular-nums transition-colors {latest
						? 'bg-primary/10 text-primary hover:bg-primary/15'
						: 'text-muted-foreground hover:bg-accent hover:text-foreground'}"
					aria-label={latest ? `Amira Solo ${current}, update ${latest.version} available` : `Amira Solo ${current}`}
				>
					{#if latest}<span class="h-2 w-2 rounded-full bg-primary" aria-hidden="true"></span>{/if}
					<span>v{current}</span>
					{#if latest}<span class="hidden sm:inline">→ {latest.version}</span>{/if}
				</button>
			{/snippet}
		</Popover.Trigger>
		<Popover.Content class="w-80" align="end">
			<div class="space-y-3">
				<div>
					<p class="text-sm font-medium">Amira Solo {current}</p>
					<p class="text-xs text-muted-foreground">
						{latest ? `Version ${latest.version} is available.` : 'You are running the latest version.'}
					</p>
				</div>
				{#if latest}
					{#if latest.notes}
						<pre class="max-h-48 overflow-auto whitespace-pre-wrap rounded bg-muted p-2 text-[11px] leading-snug">{latest.notes}</pre>
					{/if}
					<p class="text-xs text-muted-foreground">Connect to the server over SSH once and run:</p>
					<code class="block rounded bg-muted px-2 py-1.5 text-xs">sudo amira-solo-upgrade</code>
					<p class="text-[11px] text-muted-foreground">Websites and email stay online; it rolls back by itself if the panel does not start.</p>
				{/if}
				<div class="border-t pt-3">
					<Button variant="outline" size="sm" onclick={check} disabled={checking}>
						{#if checking}<Loader2 class="mr-1.5 h-3.5 w-3.5 animate-spin" />{:else}<RefreshCw class="mr-1.5 h-3.5 w-3.5" />{/if}
						Check for updates
					</Button>
				</div>
			</div>
		</Popover.Content>
	</Popover.Root>
{/if}
