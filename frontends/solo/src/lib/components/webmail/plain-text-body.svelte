<script lang="ts">
	import { linkify } from '$lib/webmail/utils';

	/** Plain-text mail: text nodes plus http(s) links only — never HTML. */
	let { text }: { text: string } = $props();
	let segments = $derived(linkify(text));
</script>

<pre class="whitespace-pre-wrap break-words px-1 font-sans text-sm leading-relaxed" data-testid="wm-message-text">{#each segments as s, i (i)}{#if s.kind === 'link'}<a
				href={s.href}
				target="_blank"
				rel="noopener noreferrer"
				class="text-primary underline underline-offset-2">{s.value}</a
			>{:else}{s.value}{/if}{/each}</pre>
