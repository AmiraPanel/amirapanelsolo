<script lang="ts">
	import { page } from '$app/state';
	import { Button } from '$lib/components/ui/button';
	import { AlertTriangle } from '@lucide/svelte';
</script>

<div class="flex flex-col items-center justify-center py-16 text-center">
	<AlertTriangle class="mb-4 h-12 w-12 text-destructive" />
	<h1 class="text-3xl font-bold text-foreground">{page.status}</h1>
	<p class="mt-2 text-muted-foreground">
		{page.error?.message ?? 'Something went wrong'}
	</p>
	<div class="mt-6 flex gap-3">
		<Button variant="outline" onclick={() => window.location.reload()}>
			Reload Page
		</Button>
		<a href="/">
			<Button>Go to Dashboard</Button>
		</a>
	</div>
</div>
