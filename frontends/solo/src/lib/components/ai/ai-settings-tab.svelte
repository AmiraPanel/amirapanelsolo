<script lang="ts">
	// Community edition: the AI assistant is part of Solo Full, which is not
	// in this repository. Settings has no AI Assistant tab.
	interface Props {
		part: 'trigger' | 'content';
		active?: boolean;
	}

	// The props are accepted and not used.
	let { ..._unused }: Props = $props();
</script>
