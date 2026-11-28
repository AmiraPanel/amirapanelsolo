<script lang="ts">
	import type { Snippet } from 'svelte';
	import * as AlertDialog from '$lib/components/ui/alert-dialog';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Loader2 } from '@lucide/svelte';

	let {
		open = $bindable(false),
		title = 'Are you sure?',
		description = 'This action cannot be undone.',
		confirmLabel = 'Delete',
		confirmPhrase,
		confirmDisabled = false,
		children,
		onConfirm
	}: {
		open: boolean;
		title?: string;
		description?: string;
		confirmLabel?: string;
		/** When set, the admin must type this (e.g. the server's hostname) before confirming. */
		confirmPhrase?: string;
		/** Keeps the confirm button disabled (e.g. until a "Reboot anyway" box is ticked). */
		confirmDisabled?: boolean;
		/** Extra content between the description and the buttons. */
		children?: Snippet;
		onConfirm: () => void | Promise<void>;
	} = $props();

	let confirming = $state(false);
	let typed = $state('');

	let phraseOk = $derived(
		!confirmPhrase || typed.trim().toLowerCase() === confirmPhrase.trim().toLowerCase()
	);

	// Start empty every time the dialog opens.
	$effect(() => {
		if (open) typed = '';
	});

	async function handleConfirm() {
		if (!phraseOk || confirmDisabled) return;
		confirming = true;
		try {
			await onConfirm();
			open = false;
		} catch {
			// Error handling is expected in the caller (toast, etc.)
		} finally {
			confirming = false;
		}
	}
</script>

<AlertDialog.Root bind:open>
	<AlertDialog.Content>
		<AlertDialog.Header>
			<AlertDialog.Title>{title}</AlertDialog.Title>
			<AlertDialog.Description>{description}</AlertDialog.Description>
		</AlertDialog.Header>
		{@render children?.()}
		{#if confirmPhrase}
			<div class="space-y-1">
				<Label for="confirm-phrase">Type <span class="font-mono">{confirmPhrase}</span> to confirm</Label>
				<Input
					id="confirm-phrase"
					autocomplete="off"
					bind:value={typed}
					onkeydown={(e) => e.key === 'Enter' && handleConfirm()}
					data-testid="confirm-phrase"
				/>
			</div>
		{/if}
		<AlertDialog.Footer>
			<AlertDialog.Cancel disabled={confirming}>Cancel</AlertDialog.Cancel>
			<Button variant="destructive" onclick={handleConfirm} disabled={confirming || !phraseOk || confirmDisabled}>
				{#if confirming}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{/if}
				{confirmLabel}
			</Button>
		</AlertDialog.Footer>
	</AlertDialog.Content>
</AlertDialog.Root>
