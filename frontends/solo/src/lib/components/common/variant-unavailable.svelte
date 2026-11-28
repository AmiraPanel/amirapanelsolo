<script lang="ts">
	import * as Card from '$lib/components/ui/card';
	import { TriangleAlert } from '@lucide/svelte';
	import { VARIANT_UNAVAILABLE, type UnsupportedFeature } from '$lib/stores/web-server';

	interface Props {
		feature: UnsupportedFeature;
	}

	let { feature }: Props = $props();
</script>

<!-- Shown in place of a page whose feature MiraServe does not have. -->
<Card.Root class="mx-auto mt-8 max-w-2xl">
	<Card.Header>
		<Card.Title class="flex items-center gap-2">
			<TriangleAlert class="size-5 text-amber-500" />
			{feature.name}: {VARIANT_UNAVAILABLE}
		</Card.Title>
		<Card.Description>
			This server's web server is MiraServe, our own memory-safe web server. MiraServe does not
			have this feature yet; with Nginx it works as usual. The administrator can switch to Nginx
			under Server → Web Server.
		</Card.Description>
	</Card.Header>
	<Card.Content>
		<p class="text-muted-foreground text-sm">
			What MiraServe needs for it: {feature.needs}.
		</p>
	</Card.Content>
</Card.Root>
