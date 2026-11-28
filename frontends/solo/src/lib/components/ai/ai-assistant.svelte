<script lang="ts">
	// Community edition: the AI assistant is part of Solo Full, which is not
	// in this repository. Nothing is shown here.
	interface Props {
		features: Record<string, boolean> | null;
		checked: boolean;
	}

	// The props are accepted and not used.
	let { ..._unused }: Props = $props();
</script>
