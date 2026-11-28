<script lang="ts">
	import * as Breadcrumb from '$lib/components/ui/breadcrumb';
	import { Home } from '@lucide/svelte';

	let {
		path,
		onnavigate
	}: {
		path: string;
		onnavigate: (path: string) => void;
	} = $props();

	interface Segment {
		label: string;
		path: string;
	}

	let segments = $derived.by(() => {
		const parts = path.split('/').filter(Boolean);
		const result: Segment[] = [];
		for (let i = 0; i < parts.length; i++) {
			result.push({
				label: parts[i],
				path: '/' + parts.slice(0, i + 1).join('/')
			});
		}
		return result;
	});
</script>

<Breadcrumb.Root>
	<Breadcrumb.List>
		<Breadcrumb.Item>
			{#if segments.length === 0}
				<Breadcrumb.Page class="flex items-center gap-1.5">
					<Home class="h-3.5 w-3.5" />
					Home
				</Breadcrumb.Page>
			{:else}
				<Breadcrumb.Link
					class="flex cursor-pointer items-center gap-1.5"
					onclick={() => onnavigate('/')}
				>
					<Home class="h-3.5 w-3.5" />
					Home
				</Breadcrumb.Link>
			{/if}
		</Breadcrumb.Item>

		{#each segments as segment, i (segment.path)}
			<Breadcrumb.Separator />
			<Breadcrumb.Item>
				{#if i === segments.length - 1}
					<Breadcrumb.Page>{segment.label}</Breadcrumb.Page>
				{:else}
					<Breadcrumb.Link
						class="cursor-pointer"
						onclick={() => onnavigate(segment.path)}
					>
						{segment.label}
					</Breadcrumb.Link>
				{/if}
			</Breadcrumb.Item>
		{/each}
	</Breadcrumb.List>
</Breadcrumb.Root>
