<script lang="ts">
	import { Input } from '$lib/components/ui/input';

	let {
		prefix = '',
		value = $bindable(''),
		id = '',
		placeholder = '',
		disabled = false,
		maxlength
	}: {
		prefix?: string;
		value?: string;
		id?: string;
		placeholder?: string;
		disabled?: boolean;
		maxlength?: number;
	} = $props();
</script>

<div class="flex">
	<div
		class="inline-flex items-center rounded-l-md border border-r-0 border-input bg-muted px-3 text-sm text-muted-foreground select-none"
	>
		{prefix}
	</div>
	<Input
		{id}
		{placeholder}
		{disabled}
		{maxlength}
		bind:value
		class="rounded-l-none"
	/>
</div>
