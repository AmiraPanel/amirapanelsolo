<script lang="ts">
	// The security summary every notification channel gets daily or weekly
	// (services::security_digest, same as Amira Pro).
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { securityApi } from '$lib/api/security';
	import type { SecuritySummaryFrequency } from '$lib/types';
	import { Button } from '$lib/components/ui/button';
	import * as Card from '$lib/components/ui/card';
	import * as Select from '$lib/components/ui/select';
	import { FileText } from '@lucide/svelte';

	const options: [SecuritySummaryFrequency, string][] = [
		['weekly', 'Every Monday'],
		['daily', 'Every day'],
		['off', 'Off']
	];
	let frequency = $state<SecuritySummaryFrequency | null>(null);
	let sending = $state(false);

	onMount(async () => {
		try {
			frequency = (await securityApi.securitySummary()).frequency;
		} catch {
			frequency = null;
		}
	});

	async function change(v: SecuritySummaryFrequency) {
		const before = frequency;
		frequency = v;
		try {
			await securityApi.setSecuritySummary(v);
			toast.success(v === 'off' ? 'Security summary turned off' : 'Saved');
		} catch (err) {
			frequency = before;
			toast.error('Could not save', { description: err instanceof Error ? err.message : 'Unknown error' });
		}
	}

	async function sendNow() {
		sending = true;
		try {
			const r = await securityApi.sendSecuritySummary();
			toast.success(`Summary sent to ${r.sent_to_channels} channel(s)`);
		} catch (err) {
			toast.error('Not sent', { description: err instanceof Error ? err.message : 'Unknown error' });
		} finally {
			sending = false;
		}
	}
</script>

{#if frequency}
	<Card.Root>
		<Card.Content class="flex flex-wrap items-center justify-between gap-4">
			<div class="flex min-w-0 max-w-3xl items-start gap-3">
				<FileText class="mt-0.5 h-5 w-5 shrink-0 text-muted-foreground" />
				<div class="min-w-0 text-sm">
					<div class="font-medium">Security summary</div>
					<p class="text-muted-foreground">
						A short report to every active channel below: what was blocked, what was found and what needs you (open findings,
						WordPress problems, plugin updates, sites without PHP hardening). Sent after 08:00 server time.
					</p>
				</div>
			</div>
			<div class="flex flex-wrap items-center gap-2">
				<Select.Root
					type="single"
					value={frequency}
					onValueChange={(v) => v && change(v as SecuritySummaryFrequency)}
				>
					<Select.Trigger class="w-40" aria-label="How often">{options.find((o) => o[0] === frequency)?.[1]}</Select.Trigger>
					<Select.Content>
						{#each options as [v, label] (v)}
							<Select.Item value={v}>{label}</Select.Item>
						{/each}
					</Select.Content>
				</Select.Root>
				<Button variant="outline" size="sm" disabled={sending} onclick={sendNow}>Send one now</Button>
			</div>
		</Card.Content>
	</Card.Root>
{/if}
