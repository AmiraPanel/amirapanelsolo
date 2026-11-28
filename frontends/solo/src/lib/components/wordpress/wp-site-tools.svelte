<script lang="ts">
	// Community edition: clone, copy data and per-site backups are part of
	// Solo Full, which is not in this repository. Nothing is shown here.
	import type { WpInstallDetail, WpJob } from '$lib/types';

	interface Props {
		full: boolean;
		wpId: string;
		install: WpInstallDetail;
		domain: string;
		siteLabel: string;
		running: boolean;
		onJobStarted: (job: WpJob) => void;
	}

	// The props are accepted and not used.
	let { ..._unused }: Props = $props();
</script>
