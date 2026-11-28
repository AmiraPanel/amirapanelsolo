<script lang="ts">
	import { page } from '$app/state';
	import { Button } from '$lib/components/ui/button';
	import { AlertTriangle } from '@lucide/svelte';
</script>

<div class="flex min-h-svh items-center justify-center bg-background p-4">
	<div class="text-center">
		<AlertTriangle class="mx-auto mb-4 h-16 w-16 text-destructive" />
		<h1 class="text-4xl font-bold text-foreground">{page.status}</h1>
		<p class="mt-2 text-lg text-muted-foreground">
			{page.error?.message ?? 'An unexpected error occurred'}
		</p>
		<div class="mt-6">
			<a href="/">
				<Button>Go to Dashboard</Button>
			</a>
		</div>
	</div>
</div>
