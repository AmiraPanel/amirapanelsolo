<script lang="ts">
	import { toast } from 'svelte-sonner';
	import { Loader2, ChevronDown, ChevronRight } from '@lucide/svelte';
	import * as AlertDialog from '$lib/components/ui/alert-dialog';
	import { Button } from '$lib/components/ui/button';
	import { Checkbox } from '$lib/components/ui/checkbox';
	import { Badge } from '$lib/components/ui/badge';
	import { domainsApi } from '$lib/api/domains';
	import { cloudflareZonesApi as cfApi, type CfCleanupPreview } from '$lib/api/cloudflare';

	/**
	 * Delete a domain, optionally removing the Cloudflare records the panel
	 * manages for it (ticked by default only for records the panel created or
	 * adopted; never records it did not write).
	 */
	let {
		open = $bindable(false),
		domain,
		owner = null,
		onDeleted
	}: {
		open: boolean;
		domain: { id: string; domain: string } | null;
		owner?: string | null;
		onDeleted?: () => void | Promise<void>;
	} = $props();

	let preview = $state<CfCleanupPreview | null>(null);
	let loadingPreview = $state(false);
	let cleanup = $state(false);
	let selected = $state<Set<string>>(new Set());
	let showRecords = $state(false);
	let deleting = $state(false);

	$effect(() => {
		if (open && domain) loadPreview(domain.id);
		if (!open) {
			preview = null;
			showRecords = false;
		}
	});

	async function loadPreview(id: string) {
		loadingPreview = true;
		preview = null;
		try {
			const p = await cfApi.cleanupPreview(id);
			preview = p;
			cleanup = p.default_on;
			selected = new Set(p.candidates.filter((c) => c.default_selected).map((c) => c.id));
		} catch {
			preview = null;
			cleanup = false;
		} finally {
			loadingPreview = false;
		}
	}

	let actionable = $derived(
		(preview?.candidates ?? []).filter((c) => c.action === 'delete' || c.action === 'update_spf')
	);

	function toggle(id: string, on: boolean) {
		const next = new Set(selected);
		if (on) next.add(id);
		else next.delete(id);
		selected = next;
	}

	async function confirm() {
		if (!domain) return;
		deleting = true;
		try {
			const ids = [...selected];
			const res = await domainsApi.delete(
				domain.id,
				cleanup && ids.length > 0 ? { cleanup: true, records: ids } : undefined
			);
			toast.success(`Domain "${domain.domain}" deleted`);
			for (const n of res.cloudflare ?? []) toast.info(n);
			open = false;
			await onDeleted?.();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete domain');
		} finally {
			deleting = false;
		}
	}

	function describe(c: CfCleanupPreview['candidates'][number]): string {
		switch (c.action) {
			case 'delete':
				return 'delete';
			case 'update_spf':
				return `remove this server from SPF → ${c.new_content}`;
			case 'leave':
				return `left alone: ${c.reason}`;
			default:
				return 'already gone';
		}
	}
</script>

<AlertDialog.Root bind:open>
	<AlertDialog.Content class="sm:max-w-[560px]">
		<AlertDialog.Header>
			<AlertDialog.Title>Delete Domain</AlertDialog.Title>
			<AlertDialog.Description>
				Are you sure you want to delete "{domain?.domain ?? 'this domain'}"{owner ? ` owned by ${owner}` : ''}? This
				action cannot be undone.
			</AlertDialog.Description>
		</AlertDialog.Header>

		{#if loadingPreview}
			<div class="flex items-center gap-2 text-sm text-muted-foreground">
				<Loader2 class="h-4 w-4 animate-spin" />Checking Cloudflare…
			</div>
		{:else if preview?.applies && (actionable.length > 0 || preview.error)}
			<div class="space-y-2 rounded-md border p-3 text-sm">
				{#if preview.error}
					<p class="text-muted-foreground">Cloudflare ({preview.zone ?? 'zone'}): {preview.error}. Records there are left as they are.</p>
				{:else}
					<label class="flex cursor-pointer items-start gap-2">
						<Checkbox checked={cleanup} onCheckedChange={(c) => (cleanup = c === true)} disabled={deleting} />
						<span>
							Also remove the {selected.size} record{selected.size === 1 ? '' : 's'} the panel manages in the
							Cloudflare zone <strong>{preview.zone}</strong>
							<span class="block text-xs text-muted-foreground">
								Only records the panel created or adopted, and only if unchanged since. From a shared SPF record
								only this server’s entries are removed.
							</span>
						</span>
					</label>
					<button
						type="button"
						class="inline-flex items-center gap-1 text-xs text-primary"
						onclick={() => (showRecords = !showRecords)}
					>
						{#if showRecords}<ChevronDown class="h-3 w-3" />{:else}<ChevronRight class="h-3 w-3" />{/if}
						{showRecords ? 'Hide' : 'Show'} records
					</button>
					{#if showRecords}
						<div class="max-h-56 space-y-1 overflow-y-auto">
							{#each preview.candidates as c (c.id)}
								{@const can = c.action === 'delete' || c.action === 'update_spf'}
								<label class="flex items-start gap-2 text-xs {can ? 'cursor-pointer' : 'opacity-60'}">
									<Checkbox
										checked={selected.has(c.id)}
										disabled={!can || !cleanup || deleting}
										onCheckedChange={(v) => toggle(c.id, v === true)}
									/>
									<span class="font-mono">{c.record_type} {c.name}</span>
									<Badge variant="outline" class="text-[10px]">{c.origin}</Badge>
									<span class="text-muted-foreground">{describe(c)}</span>
								</label>
							{/each}
						</div>
					{/if}
				{/if}
			</div>
		{/if}

		<AlertDialog.Footer>
			<AlertDialog.Cancel disabled={deleting}>Cancel</AlertDialog.Cancel>
			<Button variant="destructive" onclick={confirm} disabled={deleting || loadingPreview}>
				{#if deleting}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{/if}
				{deleting ? 'Deleting...' : 'Delete'}
			</Button>
		</AlertDialog.Footer>
	</AlertDialog.Content>
</AlertDialog.Root>
