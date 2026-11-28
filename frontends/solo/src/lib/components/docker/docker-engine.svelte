<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { CheckCircle, Container, HardDrive, Loader2, RefreshCw, Sparkles, TriangleAlert } from '@lucide/svelte';
	import { dockerApi, type DockerEngineInfo, type DockerPruneKind } from '$lib/api/docker';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';

	/** The Docker engine itself — version, updates, disk usage, cleanup. */
	let info = $state<DockerEngineInfo | null>(null);
	let loading = $state(true);
	let pruning = $state<DockerPruneKind | null>(null);
	let confirmKind = $state<DockerPruneKind | null>(null);
	let confirmOpen = $state(false);
	/** A Docker package from outside the Ubuntu archive (docker-ce): automatic updates do not reach it. */
	let notCovered = $derived(!!info && !info.auto_updates && !!info.package && info.package !== 'docker.io');

	const CLEANUPS: { kind: DockerPruneKind; title: string; help: string }[] = [
		{ kind: 'dangling_images', title: 'Dangling images', help: 'Untagged leftovers of rebuilt images and dangling build cache. Always safe.' },
		{ kind: 'unused_images', title: 'Unused images', help: 'Every image no container uses. They are pulled or rebuilt again when needed.' },
		{ kind: 'build_cache', title: 'Build cache', help: 'Layers kept to speed up builds. The next git deploy builds from scratch (slower once).' },
		{ kind: 'all', title: 'Clean up everything safe', help: 'Every unused image, the whole build cache and unused networks together.' }
	];

	async function load() {
		loading = true;
		try {
			info = await dockerApi.engine();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not read the Docker engine');
		} finally {
			loading = false;
		}
	}

	function ask(kind: DockerPruneKind) {
		confirmKind = kind;
		confirmOpen = true;
	}

	async function prune() {
		const kind = confirmKind;
		if (!kind) return;
		pruning = kind;
		try {
			const report = await dockerApi.enginePrune(kind);
			const failed = report.steps.filter((s) => s.error);
			const freed = report.steps.map((s) => (s.reclaimed ? `${s.what}: ${s.reclaimed}` : null)).filter(Boolean);
			if (failed.length) toast.error(failed.map((s) => `${s.what}: ${s.error}`).join('\n'));
			else toast.success(freed.length ? `Freed — ${freed.join(', ')}` : 'Nothing to clean up');
			await load();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Cleanup failed');
		} finally {
			pruning = null;
		}
	}

	onMount(load);
</script>

{#if loading && !info}
	<div class="grid gap-4 md:grid-cols-2"><Skeleton class="h-48" /><Skeleton class="h-48" /></div>
{:else if info}
	<div class="grid gap-4 md:grid-cols-2">
		<Card.Root>
			<Card.Header class="flex flex-row items-center justify-between space-y-0">
				<Card.Title class="flex items-center gap-2 text-base"><Container class="h-4 w-4" />Docker engine</Card.Title>
				<Button variant="ghost" size="sm" onclick={load} disabled={loading}><RefreshCw class="h-4 w-4 {loading ? 'animate-spin' : ''}" /></Button>
			</Card.Header>
			<Card.Content>
				<dl class="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
					<dt class="text-muted-foreground">Version</dt>
					<dd class="font-mono">{info.server_version ?? '—'} <span class="text-muted-foreground">(API {info.api_version ?? '—'})</span></dd>
					<dt class="text-muted-foreground">containerd</dt>
					<dd class="font-mono">{info.containerd_version ?? '—'}</dd>
					<dt class="text-muted-foreground">Platform</dt>
					<dd class="font-mono">{info.os ?? '—'}</dd>
					<dt class="text-muted-foreground">Package</dt>
					<dd class="font-mono">{info.package ?? '—'} {info.package_installed ?? ''}</dd>
				</dl>
				<div class="mt-4 rounded-md border p-3 text-sm">
					{#if info.package_candidate}
						<p class="flex items-center gap-2 font-medium text-amber-700 dark:text-amber-400"><TriangleAlert class="h-4 w-4" />Update available: {info.package_candidate}</p>
						<p class="mt-1 text-muted-foreground">
							{info.auto_updates
								? 'Automatic security updates install it by themselves (apps restart briefly with Docker).'
								: notCovered
									? `Not installed automatically: ${info.package} comes from Docker's own repository, which automatic updates do not cover. Update it with apt (apps restart briefly with Docker).`
									: 'Automatic updates are off: install it with apt (apps restart briefly with Docker).'}
						</p>
					{:else}
						<p class="flex items-center gap-2 font-medium text-emerald-700 dark:text-emerald-400"><CheckCircle class="h-4 w-4" />Up to date</p>
						<p class="mt-1 text-muted-foreground">
							{info.auto_updates
								? 'Automatic security updates are on: Docker fixes install by themselves.'
								: notCovered
									? `${info.package} comes from Docker's own repository, which automatic updates do not cover: check for Docker updates with apt now and then.`
									: 'Automatic updates are off: check for Docker updates with apt now and then.'}
						</p>
					{/if}
				</div>
			</Card.Content>
		</Card.Root>

		<Card.Root>
			<Card.Header>
				<Card.Title class="flex items-center gap-2 text-base"><HardDrive class="h-4 w-4" />Disk usage</Card.Title>
				<Card.Description>What Docker keeps on disk, and how much a cleanup can free.</Card.Description>
			</Card.Header>
			<Card.Content>
				<table class="w-full text-sm">
					<thead class="text-left text-muted-foreground">
						<tr><th class="py-1 font-normal"></th><th class="py-1 font-normal">Count</th><th class="py-1 font-normal">In use</th><th class="py-1 font-normal">Size</th><th class="py-1 font-normal">Reclaimable</th></tr>
					</thead>
					<tbody>
						{#each info.disk as d (d.kind)}
							<tr class="border-t">
								<td class="py-1.5 font-medium">{d.kind}</td>
								<td class="py-1.5">{d.total}</td>
								<td class="py-1.5">{d.active}</td>
								<td class="py-1.5 font-mono">{d.size}</td>
								<td class="py-1.5 font-mono">{d.reclaimable}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</Card.Content>
		</Card.Root>
	</div>

	<Card.Root class="mt-4">
		<Card.Header>
			<Card.Title class="flex items-center gap-2 text-base"><Sparkles class="h-4 w-4" />Cleanup</Card.Title>
			<Card.Description>
				Frees disk space. Never removes a container — running or stopped, a stopped app must still start — or a
				volume (app data).
			</Card.Description>
		</Card.Header>
		<Card.Content class="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
			{#each CLEANUPS as c (c.kind)}
				<div class="flex flex-col justify-between gap-3 rounded-md border p-3">
					<div>
						<p class="text-sm font-medium">{c.title}</p>
						<p class="text-xs text-muted-foreground">{c.help}</p>
					</div>
					<Button variant={c.kind === 'all' ? 'default' : 'outline'} size="sm" disabled={pruning !== null} onclick={() => ask(c.kind)} data-testid="docker-prune-{c.kind}">
						{#if pruning === c.kind}<Loader2 class="mr-2 h-4 w-4 animate-spin" />{/if}
						Clean up
					</Button>
				</div>
			{/each}
		</Card.Content>
	</Card.Root>

	<ConfirmDialog
		bind:open={confirmOpen}
		title="Clean up {CLEANUPS.find((c) => c.kind === confirmKind)?.title.toLowerCase() ?? ''}?"
		description={CLEANUPS.find((c) => c.kind === confirmKind)?.help ?? ''}
		confirmLabel="Clean up"
		onConfirm={prune}
	/>
{:else}
	<Badge variant="secondary">Docker engine information is not available</Badge>
{/if}
