<script lang="ts">
	// Community edition: per-site WordPress backups are part of Solo Full,
	// which is not in this repository. No Backups tab is shown.
	import type { WpJob } from '$lib/types';

	interface Props {
		part: 'trigger' | 'content';
		full: boolean;
		wpId?: string;
		visited?: boolean;
		locked?: boolean;
		onJobStarted?: (job: WpJob) => void;
	}

	// The props are accepted and not used.
	let { ..._unused }: Props = $props();

	export function load() {}
</script>
