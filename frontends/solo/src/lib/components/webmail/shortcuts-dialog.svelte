<script lang="ts">
	import * as Dialog from '$lib/components/ui/dialog';

	let { open = $bindable(false) }: { open?: boolean } = $props();

	const groups: { title: string; keys: [string, string][] }[] = [
		{
			title: 'Navigation',
			keys: [
				['j', 'Next message'],
				['k', 'Previous message'],
				['↑ ↓', 'Move in the list'],
				['Enter', 'Open message'],
				['u', 'Back to the list'],
				['/', 'Search'],
				['x', 'Select message']
			]
		},
		{
			title: 'Actions',
			keys: [
				['c', 'Compose'],
				['r', 'Reply'],
				['a', 'Reply all'],
				['f', 'Forward'],
				['e', 'Archive'],
				['#', 'Delete'],
				['s', 'Star / unstar'],
				['Shift+U', 'Mark as unread'],
				['Ctrl+Enter', 'Send (in compose)'],
				['?', 'This help']
			]
		}
	];
</script>

<Dialog.Root bind:open>
	<Dialog.Content class="sm:max-w-xl">
		<Dialog.Header>
			<Dialog.Title>Keyboard shortcuts</Dialog.Title>
			<Dialog.Description>Shortcuts work when you are not typing in a field.</Dialog.Description>
		</Dialog.Header>
		<div class="grid gap-6 sm:grid-cols-2">
			{#each groups as g (g.title)}
				<section>
					<h3 class="mb-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">{g.title}</h3>
					<dl class="space-y-1.5">
						{#each g.keys as [k, label] (k)}
							<div class="flex items-center justify-between gap-3 text-sm">
								<dt>{label}</dt>
								<dd><kbd class="rounded border bg-muted px-1.5 py-0.5 font-mono text-xs">{k}</kbd></dd>
							</div>
						{/each}
					</dl>
				</section>
			{/each}
		</div>
	</Dialog.Content>
</Dialog.Root>
