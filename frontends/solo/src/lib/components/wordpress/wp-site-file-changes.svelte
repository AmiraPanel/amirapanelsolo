<script lang="ts">
	// Community edition: the WordPress file-change watch is part of Solo
	// Full, which is not in this repository. Nothing is shown here.
	interface Props {
		full: boolean;
		wpId: string;
		locked?: boolean;
		onReviewed?: () => void;
	}

	// The props are accepted and not used.
	let { ..._unused }: Props = $props();
</script>
