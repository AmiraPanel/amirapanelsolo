<script lang="ts">
	let open = $state(true);
</script>

{#if open}
	<div
		class="fixed bottom-4 left-4 z-50 flex max-w-[calc(100vw-2rem)] flex-wrap items-center gap-x-3 gap-y-1 rounded-xl border border-primary/30 bg-background/95 px-3 py-2 text-xs shadow-lg backdrop-blur"
		role="status"
	>
		<span class="font-semibold text-primary">Demo</span>
		<span class="text-muted-foreground">Sample data, nothing is saved. Reload to reset.</span>
		<a class="font-medium text-primary underline underline-offset-2" href="https://amirapanel.com/download">
			Get Amira Solo
		</a>
		<button class="text-muted-foreground hover:text-foreground" aria-label="Hide demo notice" onclick={() => (open = false)}>
			✕
		</button>
	</div>
{/if}
