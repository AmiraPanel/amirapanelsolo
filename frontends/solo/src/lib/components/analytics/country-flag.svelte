<script lang="ts" module>
	import { polyfillCountryFlagEmojis } from 'country-flag-emoji-polyfill';
	import flagFont from 'country-flag-emoji-polyfill/dist/TwemojiCountryFlags.woff2?url';

	// Windows has no flag emoji: load the small flags-only font there (served
	// by the panel itself, not a CDN).
	let polyfilled = false;
	function ensureFlags() {
		if (polyfilled || typeof window === 'undefined') return;
		polyfilled = true;
		polyfillCountryFlagEmojis('Twemoji Country Flags', flagFont);
	}
</script>

<script lang="ts">
	import { flagEmoji } from '$lib/api/analytics';
	import { cn } from '$lib/utils';

	let {
		code,
		name = '',
		class: className = ''
	}: { code: string | null | undefined; name?: string; class?: string } = $props();

	ensureFlags();
	const emoji = $derived(code ? flagEmoji(code) : '');
</script>

{#if emoji}
	<span
		class={cn('inline-block leading-none', className)}
		style="font-family: 'Twemoji Country Flags', 'Apple Color Emoji', 'Segoe UI Emoji', 'Noto Color Emoji', sans-serif;"
		title={name || code}
		role="img"
		aria-label={name || code}>{emoji}</span
	>
{/if}
