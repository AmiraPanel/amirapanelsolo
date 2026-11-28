<script module lang="ts">
	/** Community edition: there is no license to load. */
	export async function loadLicenseStatus(): Promise<null> {
		return null;
	}
</script>

<script lang="ts">
	// Community edition: the Dashboard says what Solo Full adds.
	import { Button } from '$lib/components/ui/button';
	import * as Alert from '$lib/components/ui/alert';
	import { Sparkles } from '@lucide/svelte';

	// The props are accepted and not used.
	let { ..._unused }: { status: null } = $props();
</script>

<Alert.Root>
	<Sparkles class="h-4 w-4" />
	<Alert.Title>Amira Solo Community</Alert.Title>
	<Alert.Description class="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
		<span>Free and open source. Solo Full adds AI automation, email marketing, remote backups and more.</span>
		<Button variant="outline" size="sm" href="/admin/license" class="shrink-0 w-fit">
			See Solo Full
		</Button>
	</Alert.Description>
</Alert.Root>
