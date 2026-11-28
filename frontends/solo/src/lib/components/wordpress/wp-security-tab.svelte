<script lang="ts">
	// Security check of one WordPress site, with a Fix button per fixable
	// problem and "Fix all".
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		CircleAlert,
		CircleCheck,
		Loader2,
		RefreshCw,
		ShieldAlert,
		TriangleAlert,
		Wrench
	} from '@lucide/svelte';
	import { wordpressApi } from '$lib/api/wordpress';
	import type { WpCheckStatus, WpSecurityCheck } from '$lib/types';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import { checkTitle, CONFIRM_FIRST } from '$lib/wordpress/check-titles';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	// Solo Full (the Community export's counterpart renders nothing).
	import WpSiteFileChanges from './wp-site-file-changes.svelte';

	interface Props {
		wpId: string;
		locked?: boolean;
		/** Open the site's Plugins tab (the fix for a known vulnerability). */
		onOpenPlugins?: () => void;
	}

	let { wpId, locked = false, onOpenPlugins }: Props = $props();

	let checks = $state<WpSecurityCheck[]>([]);
	let loading = $state(true);
	let loadError = $state<string | null>(null);
	/** Solo Full: the file-change watch is part of it. */
	let full = $state(false);
	/** Ids being fixed right now. */
	let fixing = $state<Set<string>>(new Set());

	const order: Record<WpCheckStatus, number> = { danger: 0, warning: 1, ok: 2 };
	let sorted = $derived([...checks].sort((a, b) => order[a.status] - order[b.status]));
	// "Fix all" leaves out the fixes that change accounts or move files.
	let fixableIds = $derived(checks.filter((c) => c.fixable && c.status !== 'ok' && !CONFIRM_FIRST[c.id]).map((c) => c.id));
	/** The check whose fix waits for confirmation. */
	let confirmId = $state<string | null>(null);
	let confirmOpen = $state(false);
	let confirmText = $derived(confirmId ? CONFIRM_FIRST[confirmId] : null);

	function askFix(id: string) {
		if (CONFIRM_FIRST[id]) {
			confirmId = id;
			confirmOpen = true;
		} else {
			fix([id]);
		}
	}
	let counts = $derived({
		ok: checks.filter((c) => c.status === 'ok').length,
		warning: checks.filter((c) => c.status === 'warning').length,
		danger: checks.filter((c) => c.status === 'danger').length
	});

	async function load() {
		loading = true;
		loadError = null;
		try {
			const res = await wordpressApi.security(wpId);
			checks = res.checks;
			full = res.full;
		} catch (err) {
			loadError = err instanceof Error ? err.message : 'Failed to run the security check';
			toast.error(loadError);
		} finally {
			loading = false;
		}
	}

	onMount(load);

	async function fix(ids: string[]) {
		if (ids.length === 0 || fixing.size > 0) return;
		fixing = new Set(ids);
		try {
			const res = await wordpressApi.securityFix(wpId, ids);
			checks = res.checks;
			const stillBad = res.checks.filter((c) => ids.includes(c.id) && c.status !== 'ok');
			const failed = res.failed ?? [];
			if (failed.length > 0) {
				toast.error(failed.map((f) => f.error).join('; '));
			} else if (stillBad.length === 0) {
				toast.success(ids.length === 1 ? 'Fixed' : `${ids.length} issues fixed`);
			} else if (stillBad.length === ids.length) {
				toast.error(
					ids.length === 1 ? 'That could not be fixed automatically' : 'Those issues could not be fixed automatically'
				);
			} else {
				toast.warning(`${ids.length - stillBad.length} fixed, ${stillBad.length} still need attention`);
			}
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to apply the fix');
		} finally {
			fixing = new Set();
		}
	}

	function tone(status: WpCheckStatus): { icon: string; badge: string; label: string } {
		switch (status) {
			case 'ok':
				return {
					icon: 'text-green-600 dark:text-green-400',
					badge: 'border-green-600/30 bg-green-600/10 text-green-700 dark:text-green-400',
					label: 'OK'
				};
			case 'warning':
				return {
					icon: 'text-amber-600 dark:text-amber-400',
					badge: 'border-amber-600/30 bg-amber-600/10 text-amber-700 dark:text-amber-400',
					label: 'Warning'
				};
			default:
				return {
					icon: 'text-red-600 dark:text-red-400',
					badge: 'border-red-600/30 bg-red-600/10 text-red-700 dark:text-red-400',
					label: 'Risk'
				};
		}
	}
</script>

<Card.Root>
	<Card.Header class="flex flex-col gap-3 space-y-0 sm:flex-row sm:items-start sm:justify-between">
		<div class="space-y-1.5">
			<Card.Title>Security</Card.Title>
			<Card.Description>
				Common WordPress weak spots, checked for this site. Fix buttons change only the setting named.
			</Card.Description>
		</div>
		<div class="flex shrink-0 gap-2">
			<Button variant="outline" onclick={load} disabled={loading || fixing.size > 0}>
				<RefreshCw class="mr-2 h-4 w-4 {loading ? 'animate-spin' : ''}" />Check again
			</Button>
			<Button onclick={() => fix(fixableIds)} disabled={locked || loading || fixing.size > 0 || fixableIds.length === 0}>
				{#if fixing.size > 1}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{:else}
					<Wrench class="mr-2 h-4 w-4" />
				{/if}
				Fix all{fixableIds.length > 0 ? ` (${fixableIds.length})` : ''}
			</Button>
		</div>
	</Card.Header>
	<Card.Content class="space-y-4">
		{#if loading && checks.length === 0}
			<div class="space-y-2">
				{#each [1, 2, 3, 4] as n (n)}
					<Skeleton class="h-16 w-full" />
				{/each}
			</div>
		{:else if loadError && checks.length === 0}
			<div class="flex flex-col items-center gap-2 py-10 text-center">
				<ShieldAlert class="h-10 w-10 text-muted-foreground" />
				<p class="font-medium">Could not run the security check</p>
				<p class="max-w-md text-sm text-muted-foreground">{loadError}</p>
				<Button class="mt-2" variant="outline" onclick={load}>Try again</Button>
			</div>
		{:else if checks.length === 0}
			<p class="py-10 text-center text-sm text-muted-foreground">No checks available for this site.</p>
		{:else}
			<div class="flex flex-wrap gap-2 text-sm">
				<Badge variant="outline" class={tone('ok').badge}>{counts.ok} OK</Badge>
				{#if counts.warning > 0}<Badge variant="outline" class={tone('warning').badge}>{counts.warning} warning{counts.warning === 1 ? '' : 's'}</Badge>{/if}
				{#if counts.danger > 0}<Badge variant="outline" class={tone('danger').badge}>{counts.danger} at risk</Badge>{/if}
			</div>
			<ul class="divide-y rounded-md border">
				{#each sorted as check (check.id)}
					{@const t = tone(check.status)}
					<li class="flex flex-col gap-3 p-4 sm:flex-row sm:items-start">
						<div class="flex min-w-0 flex-1 gap-3">
							{#if check.status === 'ok'}
								<CircleCheck class="mt-0.5 h-5 w-5 shrink-0 {t.icon}" />
							{:else if check.status === 'warning'}
								<TriangleAlert class="mt-0.5 h-5 w-5 shrink-0 {t.icon}" />
							{:else}
								<CircleAlert class="mt-0.5 h-5 w-5 shrink-0 {t.icon}" />
							{/if}
							<div class="min-w-0 space-y-1">
								<div class="flex flex-wrap items-center gap-2">
									<p class="font-medium">{checkTitle(check)}</p>
									<Badge variant="outline" class={t.badge}>{t.label}</Badge>
								</div>
								<p class="text-sm text-muted-foreground">{check.description}</p>
								{#if check.detail}
									<p class="whitespace-pre-line break-words text-sm">{check.detail}</p>
								{/if}
							</div>
						</div>
						{#if check.id === 'known_vulns' && check.status !== 'ok' && onOpenPlugins}
							<Button size="sm" variant="outline" class="shrink-0 self-start" disabled={locked} onclick={onOpenPlugins}>
								Update plugins
							</Button>
						{/if}
						{#if check.fixable && check.status !== 'ok'}
							<Button
								size="sm"
								variant="outline"
								class="shrink-0 self-start"
								disabled={locked || fixing.size > 0}
								onclick={() => askFix(check.id)}
							>
								{#if fixing.has(check.id)}
									<Loader2 class="mr-1 h-3.5 w-3.5 animate-spin" />
								{:else}
									<Wrench class="mr-1 h-3.5 w-3.5" />
								{/if}
								Fix
							</Button>
						{/if}
					</li>
				{/each}
			</ul>
		{/if}
	</Card.Content>
</Card.Root>

<WpSiteFileChanges {full} {wpId} {locked} onReviewed={load} />

{#if confirmText}
	<ConfirmDialog
		bind:open={confirmOpen}
		title={confirmText.title}
		description={confirmText.text}
		confirmLabel={confirmText.action}
		onConfirm={async () => {
			const id = confirmId;
			if (id) await fix([id]);
		}}
	/>
{/if}
