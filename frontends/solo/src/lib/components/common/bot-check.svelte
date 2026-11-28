<script lang="ts">
	// The Turnstile widget for the login page. Shown by the page only when the
	// server says this address has to pass the check.
	import { onMount } from 'svelte';
	import { setBotCheckToken, setBotCheckRefresh } from '$lib/bot-check';

	let { siteKey }: { siteKey: string } = $props();

	const SCRIPT = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';

	type Turnstile = {
		render: (el: HTMLElement, options: Record<string, unknown>) => string;
		reset: (id: string) => void;
		remove: (id: string) => void;
	};

	let host = $state<HTMLDivElement | null>(null);
	let failed = $state(false);

	function loadScript(): Promise<Turnstile> {
		const w = window as unknown as { turnstile?: Turnstile };
		if (w.turnstile) return Promise.resolve(w.turnstile);
		return new Promise((resolve, reject) => {
			const s = document.createElement('script');
			s.src = SCRIPT;
			s.async = true;
			s.onload = () => (w.turnstile ? resolve(w.turnstile) : reject(new Error('no turnstile')));
			s.onerror = () => reject(new Error('script blocked'));
			document.head.appendChild(s);
		});
	}

	onMount(() => {
		let widgetId: string | null = null;
		let api: Turnstile | null = null;
		let gone = false;
		(async () => {
			try {
				api = await loadScript();
				if (gone || !host) return;
				widgetId = api.render(host, {
					sitekey: siteKey,
					theme: 'auto',
					callback: (t: string) => setBotCheckToken(t),
					'expired-callback': () => {
						setBotCheckToken('');
						if (widgetId) api?.reset(widgetId);
					},
					'error-callback': () => setBotCheckToken('')
				});
				setBotCheckRefresh(() => {
					if (widgetId) api?.reset(widgetId);
				});
			} catch {
				failed = true;
			}
		})();
		return () => {
			gone = true;
			setBotCheckRefresh(null);
			if (widgetId) api?.remove(widgetId);
		};
	});
</script>

<div bind:this={host} class="flex min-h-[65px] justify-center"></div>
{#if failed}
	<p class="text-center text-xs text-muted-foreground">
		The security check could not load. Turn off any content blocker for this page and reload.
	</p>
{/if}
