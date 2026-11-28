<script lang="ts">
	import { Eye, EyeOff, RefreshCw } from '@lucide/svelte';
	import { Input } from '$lib/components/ui/input';
	import { Button } from '$lib/components/ui/button';
	import { generatePassword } from '$lib/utils/password';

	let {
		id = '',
		value = $bindable(''),
		placeholder = '',
		disabled = false,
		length = 16
	}: {
		id?: string;
		value?: string;
		placeholder?: string;
		disabled?: boolean;
		length?: number;
	} = $props();

	let visible = $state(false);

	function handleGenerate() {
		value = generatePassword(length);
		visible = true;
	}
</script>

<div class="flex gap-2">
	<Input
		{id}
		type={visible ? 'text' : 'password'}
		{placeholder}
		{disabled}
		bind:value
		class="flex-1"
	/>
	<Button
		type="button"
		variant="outline"
		size="icon"
		class="shrink-0"
		{disabled}
		onclick={() => (visible = !visible)}
		title={visible ? 'Hide password' : 'Show password'}
	>
		{#if visible}
			<EyeOff class="h-4 w-4" />
		{:else}
			<Eye class="h-4 w-4" />
		{/if}
	</Button>
	<Button
		type="button"
		variant="outline"
		size="icon"
		class="shrink-0"
		{disabled}
		onclick={handleGenerate}
		title="Generate password"
	>
		<RefreshCw class="h-4 w-4" />
	</Button>
</div>
