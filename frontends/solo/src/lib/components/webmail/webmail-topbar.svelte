<script lang="ts">
	import type { Snippet } from 'svelte';
	import { goto } from '$app/navigation';
	import { toast } from 'svelte-sonner';
	import { Keyboard, LogOut, Mail, Monitor, Moon, Settings, Sun, Check, Menu, KeyRound } from '@lucide/svelte';
	import * as DropdownMenu from '$lib/components/ui/dropdown-menu';
	import { Button } from '$lib/components/ui/button';
	import MailAvatar from './mail-avatar.svelte';
	import { branding, type BrandingState } from '$lib/stores/branding';
	import { webmailApi, type WebmailTheme } from '$lib/api/webmail';
	import { useMailStore } from '$lib/webmail/mail-store.svelte';
	import { cn } from '$lib/utils';

	let { onmenu, children }: { onmenu?: () => void; children?: Snippet } = $props();

	const store = useMailStore();
	let brand = $state<BrandingState | null>(null);
	$effect(() => branding.subscribe((b) => (brand = b)));

	let me = $derived(store.me);
	let name = $derived(store.settings.display_name || me?.display_name || '');

	async function setTheme(theme: WebmailTheme) {
		const prev = store.settings.theme;
		store.settings.theme = theme;
		try {
			const saved = await webmailApi.updateSettings($state.snapshot(store.settings));
			if (saved) store.settings = saved;
		} catch (err) {
			store.settings.theme = prev;
			toast.error(err instanceof Error ? err.message : 'Could not save the theme');
		}
	}

	async function logout() {
		try {
			await webmailApi.logout();
		} catch {
			// the cookie is cleared server-side or already gone
		}
		goto('/webmail/login?reason=logged_out', { replaceState: true });
	}

	const themes: { value: WebmailTheme; label: string; icon: typeof Sun }[] = [
		{ value: 'light', label: 'Light', icon: Sun },
		{ value: 'dark', label: 'Dark', icon: Moon },
		{ value: 'system', label: 'System', icon: Monitor }
	];
</script>

<header class="flex h-14 shrink-0 items-center gap-2 border-b bg-background px-3 md:px-4">
	{#if onmenu}
		<Button variant="ghost" size="icon" class="h-9 w-9 lg:hidden" onclick={onmenu} aria-label="Open folders">
			<Menu class="h-5 w-5" />
		</Button>
	{/if}
	<a href="/webmail" class="flex min-w-0 items-center gap-2.5" aria-label="Webmail home">
		{#if brand?.logo_url}
			<img src={brand.logo_url} alt="" class="h-7 w-auto max-w-[8rem] object-contain" />
		{:else}
			<span class="flex h-8 w-8 items-center justify-center rounded-lg bg-primary text-primary-foreground">
				<Mail class="h-4 w-4" />
			</span>
		{/if}
		<span class="hidden truncate text-sm font-semibold sm:inline">Webmail</span>
	</a>
	<span
		class={cn(
			'ml-1 h-2 w-2 shrink-0 rounded-full',
			store.liveStatus === 'live' ? 'bg-emerald-500' : store.liveStatus === 'connecting' ? 'bg-amber-400' : 'bg-muted-foreground/40'
		)}
		title={store.liveStatus === 'live' ? 'Live updates on' : store.liveStatus === 'connecting' ? 'Connecting…' : 'Offline — retrying'}
		role="img"
		aria-label={store.liveStatus === 'live' ? 'Live updates on' : store.liveStatus === 'connecting' ? 'Connecting' : 'Live updates offline'}
	></span>

	<div class="min-w-0 flex-1">{@render children?.()}</div>

	{#if store.openedBy}
		<span
			class="hidden max-w-[16rem] shrink-0 items-center gap-1.5 truncate rounded-full border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-xs text-amber-800 dark:text-amber-300 xl:inline-flex"
			title="This webmail session was opened from the panel by {store.openedBy}"
			data-testid="wm-opened-by"
		>
			<KeyRound class="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
			<span class="truncate">Opened from the panel by {store.openedBy}</span>
		</span>
		<span
			class="flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300 xl:hidden"
			title="Opened from the panel by {store.openedBy}"
			role="img"
			aria-label="Opened from the panel by {store.openedBy}"
		>
			<KeyRound class="h-3.5 w-3.5" />
		</span>
	{/if}

	<DropdownMenu.Root>
		<DropdownMenu.Trigger>
			{#snippet child({ props })}
				<button
					{...props}
					type="button"
					class="flex items-center gap-2 rounded-full p-0.5 pr-0.5 outline-none hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50 md:pr-3"
					aria-label="Account menu for {me?.email ?? ''}"
					data-testid="wm-account-menu"
				>
					<MailAvatar address={me ? { name: name || null, address: me.email } : null} size="sm" />
					<span class="hidden max-w-[14rem] truncate text-sm md:inline">{me?.email ?? ''}</span>
				</button>
			{/snippet}
		</DropdownMenu.Trigger>
		<DropdownMenu.Content align="end" class="w-60">
			<DropdownMenu.Label class="font-normal">
				{#if name}<p class="truncate text-sm font-medium">{name}</p>{/if}
				<p class="truncate text-xs text-muted-foreground">{me?.email ?? ''}</p>
				{#if store.openedBy}
					<p class="mt-1 truncate text-xs text-amber-700 dark:text-amber-300">Opened from the panel by {store.openedBy}</p>
				{/if}
			</DropdownMenu.Label>
			<DropdownMenu.Separator />
			<DropdownMenu.Item onclick={() => goto('/webmail/settings')} data-testid="wm-settings-link">
				<Settings class="h-4 w-4" /> Settings
			</DropdownMenu.Item>
			<DropdownMenu.Item onclick={() => (store.shortcutsOpen = true)}>
				<Keyboard class="h-4 w-4" /> Keyboard shortcuts
				<DropdownMenu.Shortcut>?</DropdownMenu.Shortcut>
			</DropdownMenu.Item>
			<DropdownMenu.Separator />
			<DropdownMenu.Label class="text-xs font-normal text-muted-foreground">Theme</DropdownMenu.Label>
			{#each themes as t (t.value)}
				<DropdownMenu.Item onclick={() => setTheme(t.value)}>
					<t.icon class="h-4 w-4" />
					{t.label}
					{#if store.settings.theme === t.value}<Check class="ml-auto h-4 w-4" />{/if}
				</DropdownMenu.Item>
			{/each}
			<DropdownMenu.Separator />
			<DropdownMenu.Item onclick={logout} data-testid="wm-logout">
				<LogOut class="h-4 w-4" /> Sign out
			</DropdownMenu.Item>
		</DropdownMenu.Content>
	</DropdownMenu.Root>
</header>
