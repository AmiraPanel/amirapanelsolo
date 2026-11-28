<script lang="ts">
	import { Moon, Sun } from '@lucide/svelte';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import {
		adaptColorsForDark,
		buildSrcdoc,
		hardenMailHtml,
		inlineSameOriginImages,
		laoFontFaces,
		type FrameTheme
	} from '$lib/webmail/utils';
	import { cn } from '$lib/utils';

	/**
	 * HTML mail, isolated: `sandbox` without allow-scripts / allow-same-origin
	 * (opaque origin, no script at all), a CSP meta inside the srcdoc, links
	 * forced to new tabs without a referrer.
	 *
	 * Height: the parent cannot measure an opaque-origin document and the
	 * frame runs no script to report it, so the frame is sized to the reading
	 * pane (`height`, from the pane's measured height) and scrolls internally.
	 * The pane scrolls the header block away first, then the message fills
	 * the whole pane — no clipped content, no double scrollbars at rest.
	 *
	 * Dark mode (`dark`): mail without its own backgrounds is shown on a dark
	 * page with its dark text colours lightened; mail the sender designed
	 * (backgrounds) stays light in a framed card, with an opt-in inverted
	 * "View in dark" fallback.
	 */
	let {
		html,
		height,
		dark = false,
		title = 'Message content'
	}: { html: string; height: number; dark?: boolean; title?: string } = $props();

	let srcdoc = $state<string | null>(null);
	let styled = $state(false);
	let forceDark = $state(false);

	// A new message starts as designed.
	$effect(() => {
		void html;
		forceDark = false;
		styled = false;
	});

	let theme = $derived<FrameTheme>(!dark ? 'light' : !styled ? 'dark' : forceDark ? 'invert' : 'light');

	$effect(() => {
		const source = html;
		const isDark = dark;
		const invert = forceDark;
		let cancelled = false;
		srcdoc = null;
		(async () => {
			const h = hardenMailHtml(source);
			const t: FrameTheme = !isDark ? 'light' : !h.styled ? 'dark' : invert ? 'invert' : 'light';
			const body = t === 'dark' ? adaptColorsForDark(h.body) : h.body;
			const [withImages, fontFaces] = await Promise.all([inlineSameOriginImages(body), laoFontFaces(body)]);
			if (cancelled) return;
			styled = h.styled;
			srcdoc = buildSrcdoc(withImages, { origin: window.location.origin, fontFaces, theme: t });
		})();
		return () => {
			cancelled = true;
		};
	});
</script>

{#if dark && styled}
	<div class="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground" data-testid="wm-light-mode-hint">
		{#if forceDark}
			<Moon class="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
			<span class="flex-1">Shown with inverted colours. Some parts may look different.</span>
			<button type="button" class="font-medium text-primary underline-offset-2 hover:underline" onclick={() => (forceDark = false)}>
				View original
			</button>
		{:else}
			<Sun class="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
			<span class="flex-1">This message is shown in light mode to keep the sender's design.</span>
			<button
				type="button"
				class="font-medium text-primary underline-offset-2 hover:underline"
				onclick={() => (forceDark = true)}
				data-testid="wm-view-in-dark"
			>
				View in dark
			</button>
		{/if}
	</div>
{/if}

{#if srcdoc === null}
	<div class="space-y-3 p-5" style="height: {Math.max(240, height)}px">
		<Skeleton class="h-4 w-3/4" />
		<Skeleton class="h-4 w-full" />
		<Skeleton class="h-4 w-5/6" />
		<Skeleton class="h-4 w-2/3" />
	</div>
{:else}
	<iframe
		{title}
		{srcdoc}
		sandbox="allow-popups allow-popups-to-escape-sandbox"
		referrerpolicy="no-referrer"
		loading="eager"
		class={cn(
			'block w-full',
			theme === 'dark' ? 'bg-background' : theme === 'invert' ? 'rounded-lg border bg-black' : 'rounded-lg border bg-white',
			dark && theme === 'light' && 'border-border shadow-sm ring-4 ring-muted/40'
		)}
		style="height: {Math.max(240, height)}px"
		data-testid="wm-message-frame"
		data-theme={theme}
	></iframe>
{/if}
