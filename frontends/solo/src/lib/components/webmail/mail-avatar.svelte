<script lang="ts">
	import type { MailAddress } from '$lib/api/webmail';
	import { avatarHue, initials } from '$lib/webmail/utils';
	import { cn } from '$lib/utils';

	let {
		address,
		size = 'md',
		class: className
	}: { address: MailAddress | null | undefined; size?: 'sm' | 'md' | 'lg'; class?: string } = $props();

	let hue = $derived(avatarHue(address?.address));
	let text = $derived(initials(address));
</script>

<span
	aria-hidden="true"
	class={cn(
		'inline-flex shrink-0 select-none items-center justify-center rounded-full font-semibold text-white',
		size === 'sm' && 'h-7 w-7 text-[11px]',
		size === 'md' && 'h-9 w-9 text-xs',
		size === 'lg' && 'h-11 w-11 text-sm',
		className
	)}
	style="background-color: hsl({hue} 55% 45%)"
>
	{text}
</span>
