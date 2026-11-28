<script module lang="ts">
	import type { BackupDestination } from '$lib/types';

	/** Community edition: backups are local; remote destinations are part of Solo Full. */
	export async function listRemoteDestinations(): Promise<BackupDestination[]> {
		return [];
	}
</script>

<script lang="ts">
	// Community edition: remote backup destinations are part of Solo Full,
	// which is not in this repository. No destination picker is shown.
	interface Props {
		destinations: BackupDestination[];
		value: string;
		disabled?: boolean;
	}

	let { value = $bindable('') }: Props = $props();
</script>
