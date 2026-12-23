<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { setMode } from 'mode-watcher';
	import { toast } from 'svelte-sonner';
	import {
		ArrowLeft,
		BookUser,
		Monitor,
		Smartphone,
		Tablet,
		RefreshCw,
		Filter,
		KeyRound,
		Loader2,
		LogOut,
		Palmtree,
		Settings2,
		ShieldCheck,
		UserRound,
		Eye,
		EyeOff
	} from '@lucide/svelte';
	import * as Card from '$lib/components/ui/card';
	import * as Tabs from '$lib/components/ui/tabs';
	import * as Select from '$lib/components/ui/select';
	import * as Alert from '$lib/components/ui/alert';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Switch } from '$lib/components/ui/switch';
	import { Textarea } from '$lib/components/ui/textarea';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import WebmailTopbar from '$lib/components/webmail/webmail-topbar.svelte';
	import RichEditor from '$lib/components/webmail/rich-editor.svelte';
	import ContactsManager from '$lib/components/webmail/contacts-manager.svelte';
	import FiltersManager from '$lib/components/webmail/filters-manager.svelte';
	import MiramailApps from '$lib/components/webmail/miramail-apps.svelte';
	import {
		normalizeImagePolicy,
		webmailApi,
		WebmailApiError,
		type WebmailSession,
		type RemoteImagesPolicy,
		type ReplyQuote,
		type VacationSettings,
		type WebmailSettings,
		type WebmailTheme
	} from '$lib/api/webmail';
	import { useMailStore } from '$lib/webmail/mail-store.svelte';
	import { fullDate, parseUserAgent, relativeDate } from '$lib/webmail/utils';
	import { branding, type BrandingState } from '$lib/stores/branding';

	const store = useMailStore();
	let brand = $state<BrandingState | null>(null);
	$effect(() => branding.subscribe((b) => (brand = b)));

	const TABS = ['profile', 'reading', 'vacation', 'filters', 'contacts', 'security'] as const;
	type Tab = (typeof TABS)[number];
	let tab = $derived.by<Tab>(() => {
		const t = page.url.searchParams.get('tab') as Tab | null;
		return t && TABS.includes(t) ? t : 'profile';
	});

	function setTab(t: string) {
		const u = new URL(page.url);
		u.searchParams.set('tab', t);
		void goto(`${u.pathname}${u.search}`, { replaceState: true, keepFocus: true, noScroll: true });
	}

	// ── Profile & reading (one settings document) ───────────────────────────
	let form = $state<WebmailSettings>(
		untrack(() => {
			const snap = $state.snapshot(store.settings);
			return { ...snap, remote_images: normalizeImagePolicy(snap.remote_images) };
		})
	);
	let savingSettings = $state(false);
	let signatureKey = $state(0);

	async function saveSettings(part: (keyof WebmailSettings)[], label: string) {
		savingSettings = true;
		const next: WebmailSettings = { ...$state.snapshot(store.settings) };
		for (const k of part) (next as unknown as Record<string, unknown>)[k] = form[k];
		next.display_name = next.display_name.trim();
		try {
			const saved = await webmailApi.updateSettings(next);
			store.settings = { ...next, ...(saved ?? {}) };
			toast.success(`${label} saved`);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not save the settings');
		} finally {
			savingSettings = false;
		}
	}

	const REMOTE: { value: RemoteImagesPolicy; label: string; hint: string; recommended?: boolean }[] = [
		{
			value: 'proxy',
			label: 'Show images through a privacy proxy',
			hint: "Images load automatically, fetched by the mail server: senders can't see your IP address or browser.",
			recommended: true
		},
		{
			value: 'contacts',
			label: 'Only from my contacts',
			hint: 'Images from people in your contacts load through the proxy; others wait until you choose to show them.'
		},
		{ value: 'never', label: 'Ask before showing images', hint: 'Images stay blocked until you choose to show them, message by message.' }
	];
	const THEMES: { value: WebmailTheme; label: string }[] = [
		{ value: 'system', label: 'Same as my device' },
		{ value: 'light', label: 'Light' },
		{ value: 'dark', label: 'Dark' }
	];
	const QUOTE: { value: ReplyQuote; label: string }[] = [
		{ value: 'top', label: 'Above the quoted message' },
		{ value: 'bottom', label: 'Below the quoted message' }
	];
	const PAGE_SIZES = [25, 50, 100, 200];
	const DELAYS: { value: number; label: string }[] = [
		{ value: 0, label: 'Immediately' },
		{ value: 2, label: 'After 2 seconds' },
		{ value: 5, label: 'After 5 seconds' },
		{ value: 10, label: 'After 10 seconds' }
	];

	// Preview the theme while choosing; revert if the page is left unsaved.
	$effect(() => {
		const theme = form.theme;
		untrack(() => setMode(theme));
	});
	onMount(() => () => untrack(() => setMode(store.settings.theme)));

	// ── Vacation ────────────────────────────────────────────────────────────
	let vacation = $state<VacationSettings>({ enabled: false, subject: '', body: '', start_date: null, end_date: null });
	let vacationLoaded = $state(false);
	let vacationError = $state('');
	let savingVacation = $state(false);

	async function loadVacation() {
		vacationError = '';
		try {
			const v = await webmailApi.getVacation();
			vacation = {
				enabled: !!v?.enabled,
				subject: v?.subject ?? '',
				body: v?.body ?? '',
				start_date: v?.start_date ?? null,
				end_date: v?.end_date ?? null
			};
		} catch (err) {
			vacationError = err instanceof Error ? err.message : 'Could not load the vacation reply';
		} finally {
			vacationLoaded = true;
		}
	}

	async function saveVacation(e: SubmitEvent) {
		e.preventDefault();
		if (vacation.enabled && !vacation.body.trim()) {
			toast.error('Write the reply message first.');
			return;
		}
		if (vacation.start_date && vacation.end_date && vacation.end_date < vacation.start_date) {
			toast.error('The end date is before the start date.');
			return;
		}
		savingVacation = true;
		try {
			const body: VacationSettings = {
				enabled: vacation.enabled,
				subject: vacation.subject.trim(),
				body: vacation.body,
				start_date: vacation.start_date || null,
				end_date: vacation.end_date || null
			};
			const saved = await webmailApi.updateVacation(body);
			if (saved) vacation = { ...body, ...saved };
			toast.success(vacation.enabled ? 'Vacation reply is on' : 'Vacation reply saved (off)');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not save the vacation reply');
		} finally {
			savingVacation = false;
		}
	}

	// ── Security ────────────────────────────────────────────────────────────
	let currentPw = $state('');
	let newPw = $state('');
	let confirmPw = $state('');
	let showPw = $state(false);
	let pwError = $state('');
	let changingPw = $state(false);
	let logoutAllOpen = $state(false);
	let appsRefresh = $state(0);

	async function changePassword(e: SubmitEvent) {
		e.preventDefault();
		pwError = '';
		if (newPw.length < 8) {
			pwError = 'The new password must be at least 8 characters.';
			return;
		}
		if (newPw !== confirmPw) {
			pwError = 'The new passwords do not match.';
			return;
		}
		if (newPw === currentPw) {
			pwError = 'Choose a password different from the current one.';
			return;
		}
		changingPw = true;
		try {
			await webmailApi.changePassword(currentPw, newPw);
			currentPw = newPw = confirmPw = '';
			toast.success('Password changed. Other sessions were signed out.');
			void loadSessions();
			// A password change ends every MiraMail access too.
			appsRefresh++;
		} catch (err) {
			pwError = err instanceof Error ? err.message : 'Could not change the password';
		} finally {
			changingPw = false;
		}
	}

	async function logoutAll() {
		try {
			await webmailApi.logoutAll();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Could not sign out everywhere');
			throw err;
		}
		await goto('/webmail/login?reason=logged_out', { replaceState: true });
	}

	// ── Active sessions ─────────────────────────────────────────────────────
	let sessions = $state<WebmailSession[]>([]);
	let sessionsLoaded = $state(false);
	let sessionsError = $state('');
	let endingSession = $state<string | null>(null);

	let sortedSessions = $derived(
		[...sessions].sort((a, b) => Number(b.current) - Number(a.current) || b.last_active_at.localeCompare(a.last_active_at))
	);

	async function loadSessions() {
		sessionsError = '';
		try {
			sessions = (await webmailApi.sessions()) ?? [];
		} catch (err) {
			sessionsError = err instanceof Error ? err.message : 'Could not load the sessions';
		} finally {
			sessionsLoaded = true;
		}
	}

	async function endSession(s: WebmailSession) {
		endingSession = s.id;
		try {
			await webmailApi.endSession(s.id);
			sessions = sessions.filter((x) => x.id !== s.id);
			toast.success(`Signed out ${parseUserAgent(s.user_agent).label}`);
		} catch (err) {
			if (err instanceof WebmailApiError && err.status === 404) {
				sessions = sessions.filter((x) => x.id !== s.id);
			} else {
				toast.error(err instanceof Error ? err.message : 'Could not sign out that session');
			}
		} finally {
			endingSession = null;
		}
	}

	// Load when the Security tab is first shown.
	$effect(() => {
		if (tab === 'security' && !sessionsLoaded) untrack(() => void loadSessions());
	});

	onMount(() => {
		void loadVacation();
	});

	const NAV: { value: Tab; label: string; icon: typeof UserRound }[] = [
		{ value: 'profile', label: 'Profile', icon: UserRound },
		{ value: 'reading', label: 'Reading', icon: Settings2 },
		{ value: 'vacation', label: 'Vacation', icon: Palmtree },
		{ value: 'filters', label: 'Filters', icon: Filter },
		{ value: 'contacts', label: 'Contacts', icon: BookUser },
		{ value: 'security', label: 'Security', icon: ShieldCheck }
	];
</script>

<svelte:head>
	<title>Settings · Webmail · {brand?.panel_name ?? 'Amira Solo'}</title>
</svelte:head>

<div class="flex h-dvh flex-col bg-background">
	<WebmailTopbar />

	<div class="min-h-0 flex-1 overflow-y-auto bg-muted/20">
		<div class="mx-auto w-full max-w-4xl px-4 py-6 md:px-6">
			<div class="mb-6 flex items-center gap-3">
				<Button variant="ghost" size="icon" href="/webmail" aria-label="Back to mail"><ArrowLeft class="h-5 w-5" /></Button>
				<div>
					<h1 class="text-xl font-semibold tracking-tight">Settings</h1>
					<p class="text-sm text-muted-foreground">{store.email}</p>
				</div>
			</div>

			<Tabs.Root value={tab} onValueChange={setTab}>
				<Tabs.List class="mb-4 h-auto w-full justify-start overflow-x-auto">
					{#each NAV as n (n.value)}
						<Tabs.Trigger value={n.value} class="flex-none gap-1.5 px-3" data-testid="wm-settings-tab-{n.value}">
							<n.icon class="h-4 w-4" />
							{n.label}
						</Tabs.Trigger>
					{/each}
				</Tabs.List>

				<!-- Profile -->
				<Tabs.Content value="profile">
					<Card.Root>
						<Card.Header>
							<Card.Title>Profile</Card.Title>
							<Card.Description>How your name appears to the people you write to, and your signature.</Card.Description>
						</Card.Header>
						<Card.Content class="space-y-5">
							<div class="space-y-2">
								<Label for="wm-display-name">Display name</Label>
								<Input id="wm-display-name" bind:value={form.display_name} maxlength={100} placeholder="Jane Doe" autocomplete="name" />
								<p class="text-xs text-muted-foreground">Mail is sent as “{form.display_name || 'Your name'}” &lt;{store.email}&gt;.</p>
							</div>
							<div class="space-y-2">
								<Label id="wm-signature-label">Signature</Label>
								<div class="overflow-hidden rounded-md border" data-testid="wm-signature-editor">
									{#key signatureKey}
										<RichEditor
											content={form.signature_html}
											label="Signature"
											placeholder="Best regards, …"
											compact
											contentClass="min-h-28"
											onchange={(h, t) => (form.signature_html = t.trim() ? h : '')}
										/>
									{/key}
								</div>
								<p class="text-xs text-muted-foreground">Added to new messages, replies and forwards.</p>
							</div>
						</Card.Content>
						<Card.Footer class="justify-end gap-2">
							<Button
								variant="outline"
								disabled={savingSettings}
								onclick={() => {
									form.display_name = store.settings.display_name;
									form.signature_html = store.settings.signature_html;
									signatureKey++;
								}}>Reset</Button
							>
							<Button disabled={savingSettings} onclick={() => saveSettings(['display_name', 'signature_html'], 'Profile')} data-testid="wm-save-profile">
								{#if savingSettings}<Loader2 class="h-4 w-4 animate-spin" />{/if}
								Save
							</Button>
						</Card.Footer>
					</Card.Root>
				</Tabs.Content>

				<!-- Reading -->
				<Tabs.Content value="reading">
					<Card.Root>
						<Card.Header>
							<Card.Title>Reading &amp; display</Card.Title>
							<Card.Description>Privacy, appearance and how messages are handled.</Card.Description>
						</Card.Header>
						<Card.Content class="space-y-6">
							<fieldset class="space-y-2">
								<legend class="text-sm font-medium">Remote images</legend>
								<div class="grid gap-2">
									{#each REMOTE as r (r.value)}
										<label class="flex cursor-pointer items-start gap-3 rounded-lg border p-3 has-[:checked]:border-primary has-[:checked]:bg-primary/5">
											<input
												type="radio"
												name="wm-remote"
												value={r.value}
												bind:group={form.remote_images}
												class="mt-1 accent-[var(--primary)]"
												data-testid="wm-remote-{r.value}"
											/>
											<span>
												<span class="block text-sm font-medium"
													>{r.label}{#if r.recommended}<span
															class="ml-2 rounded-full bg-primary/10 px-2 py-px align-middle text-[11px] font-medium text-primary">Recommended</span
														>{/if}</span
												>
												<span class="block text-xs text-muted-foreground">{r.hint}</span>
											</span>
										</label>
									{/each}
								</div>
							</fieldset>

							<div class="grid gap-4 sm:grid-cols-2">
								<div class="space-y-2">
									<Label for="wm-theme">Theme</Label>
									<Select.Root type="single" bind:value={form.theme}>
										<Select.Trigger id="wm-theme" class="w-full">{THEMES.find((t) => t.value === form.theme)?.label}</Select.Trigger>
										<Select.Content>
											{#each THEMES as t (t.value)}<Select.Item value={t.value} label={t.label} />{/each}
										</Select.Content>
									</Select.Root>
								</div>
								<div class="space-y-2">
									<Label for="wm-page-size">Messages per page</Label>
									<Select.Root
										type="single"
										value={String(form.page_size)}
										onValueChange={(v) => (form.page_size = Number(v) || 50)}
									>
										<Select.Trigger id="wm-page-size" class="w-full">{form.page_size}</Select.Trigger>
										<Select.Content>
											{#each PAGE_SIZES as s (s)}<Select.Item value={String(s)} label={String(s)} />{/each}
										</Select.Content>
									</Select.Root>
								</div>
								<div class="space-y-2">
									<Label for="wm-mark-read">Mark messages as read</Label>
									<Select.Root
										type="single"
										value={String(form.mark_read_delay_s)}
										onValueChange={(v) => (form.mark_read_delay_s = Number(v) || 0)}
									>
										<Select.Trigger id="wm-mark-read" class="w-full">
											{DELAYS.find((d) => d.value === form.mark_read_delay_s)?.label ?? `After ${form.mark_read_delay_s} s`}
										</Select.Trigger>
										<Select.Content>
											{#each DELAYS as d (d.value)}<Select.Item value={String(d.value)} label={d.label} />{/each}
										</Select.Content>
									</Select.Root>
								</div>
								<div class="space-y-2">
									<Label for="wm-reply-quote">When replying, write</Label>
									<Select.Root type="single" bind:value={form.reply_quote}>
										<Select.Trigger id="wm-reply-quote" class="w-full">{QUOTE.find((x) => x.value === form.reply_quote)?.label}</Select.Trigger>
										<Select.Content>
											{#each QUOTE as x (x.value)}<Select.Item value={x.value} label={x.label} />{/each}
										</Select.Content>
									</Select.Root>
								</div>
							</div>
						</Card.Content>
						<Card.Footer class="justify-end">
							<Button
								disabled={savingSettings}
								onclick={() => saveSettings(['remote_images', 'theme', 'page_size', 'mark_read_delay_s', 'reply_quote'], 'Settings')}
								data-testid="wm-save-reading"
							>
								{#if savingSettings}<Loader2 class="h-4 w-4 animate-spin" />{/if}
								Save
							</Button>
						</Card.Footer>
					</Card.Root>
				</Tabs.Content>

				<!-- Vacation -->
				<Tabs.Content value="vacation">
					<Card.Root>
						<Card.Header>
							<Card.Title>Vacation reply</Card.Title>
							<Card.Description>Send an automatic answer while you are away. Each sender gets it at most once a day.</Card.Description>
						</Card.Header>
						{#if !vacationLoaded}
							<Card.Content class="space-y-3"><Skeleton class="h-6 w-40" /><Skeleton class="h-9 w-full" /><Skeleton class="h-28 w-full" /></Card.Content>
						{:else}
							<form class="flex flex-col gap-6" onsubmit={saveVacation}>
								<Card.Content class="space-y-5">
									{#if vacationError}
										<Alert.Root variant="destructive"><Alert.Description>{vacationError}</Alert.Description></Alert.Root>
									{/if}
									<div class="flex items-center justify-between gap-4 rounded-lg border p-3">
										<div>
											<Label for="wm-vacation-on" class="text-sm font-medium">Automatic reply</Label>
											<p class="text-xs text-muted-foreground">{vacation.enabled ? 'On — senders get your reply.' : 'Off'}</p>
										</div>
										<Switch id="wm-vacation-on" bind:checked={vacation.enabled} data-testid="wm-vacation-toggle" />
									</div>
									<div class="grid gap-4 sm:grid-cols-2">
										<div class="space-y-2">
											<Label for="wm-vacation-start">First day (optional)</Label>
											<Input id="wm-vacation-start" type="date" value={vacation.start_date ?? ''} oninput={(e) => (vacation.start_date = e.currentTarget.value || null)} />
										</div>
										<div class="space-y-2">
											<Label for="wm-vacation-end">Last day (optional)</Label>
											<Input id="wm-vacation-end" type="date" value={vacation.end_date ?? ''} oninput={(e) => (vacation.end_date = e.currentTarget.value || null)} />
										</div>
									</div>
									<div class="space-y-2">
										<Label for="wm-vacation-subject">Subject</Label>
										<Input id="wm-vacation-subject" bind:value={vacation.subject} maxlength={200} placeholder="Out of office" />
									</div>
									<div class="space-y-2">
										<Label for="wm-vacation-body">Message</Label>
										<Textarea id="wm-vacation-body" bind:value={vacation.body} rows={6} maxlength={4000} placeholder="I'm away until Monday and will reply when I'm back." />
									</div>
								</Card.Content>
								<Card.Footer class="justify-end">
									<Button type="submit" disabled={savingVacation} data-testid="wm-save-vacation">
										{#if savingVacation}<Loader2 class="h-4 w-4 animate-spin" />{/if}
										Save
									</Button>
								</Card.Footer>
							</form>
						{/if}
					</Card.Root>
				</Tabs.Content>

				<!-- Filters -->
				<Tabs.Content value="filters">
					<Card.Root>
						<Card.Header>
							<Card.Title>Filters</Card.Title>
							<Card.Description>
								Sort, flag, forward or delete incoming mail automatically. Filters run on the mail server, so they work even when
								webmail is closed and for mail apps too.
							</Card.Description>
						</Card.Header>
						<Card.Content>
							{#if tab === 'filters'}<FiltersManager />{/if}
						</Card.Content>
					</Card.Root>
				</Tabs.Content>

				<!-- Contacts -->
				<Tabs.Content value="contacts">
					<Card.Root>
						<Card.Header>
							<Card.Title>Contacts</Card.Title>
							<Card.Description>People you write to often. Import them from another address book (vCard or CSV), or export them as a vCard file.</Card.Description>
						</Card.Header>
						<Card.Content>
							{#if tab === 'contacts'}<ContactsManager />{/if}
						</Card.Content>
					</Card.Root>
				</Tabs.Content>

				<!-- Security -->
				<Tabs.Content value="security" class="space-y-4">
					<Card.Root>
						<Card.Header>
							<Card.Title class="flex items-center gap-2"><KeyRound class="h-4 w-4" /> Change password</Card.Title>
							<Card.Description>This changes the password of the mailbox everywhere (mail apps too). Other webmail sessions are signed out.</Card.Description>
						</Card.Header>
						<form class="flex flex-col gap-6" onsubmit={changePassword}>
							<Card.Content class="space-y-4">
								<input type="text" autocomplete="username" value={store.email} class="hidden" readonly aria-hidden="true" tabindex="-1" />
								<div class="space-y-2">
									<Label for="wm-current-pw">Current password</Label>
									<Input id="wm-current-pw" type={showPw ? 'text' : 'password'} bind:value={currentPw} autocomplete="current-password" required />
								</div>
								<div class="grid gap-4 sm:grid-cols-2">
									<div class="space-y-2">
										<Label for="wm-new-pw">New password</Label>
										<Input id="wm-new-pw" type={showPw ? 'text' : 'password'} bind:value={newPw} autocomplete="new-password" required minlength={8} />
									</div>
									<div class="space-y-2">
										<Label for="wm-confirm-pw">Repeat new password</Label>
										<Input id="wm-confirm-pw" type={showPw ? 'text' : 'password'} bind:value={confirmPw} autocomplete="new-password" required />
									</div>
								</div>
								<button type="button" class="flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground" onclick={() => (showPw = !showPw)} aria-pressed={showPw}>
									{#if showPw}<EyeOff class="h-3.5 w-3.5" />{:else}<Eye class="h-3.5 w-3.5" />{/if}
									{showPw ? 'Hide passwords' : 'Show passwords'}
								</button>
								{#if pwError}<p class="text-sm text-destructive" role="alert">{pwError}</p>{/if}
							</Card.Content>
							<Card.Footer class="justify-end">
								<Button type="submit" disabled={changingPw || !currentPw || !newPw || !confirmPw} data-testid="wm-change-password">
									{#if changingPw}<Loader2 class="h-4 w-4 animate-spin" />{/if}
									Change password
								</Button>
							</Card.Footer>
						</form>
					</Card.Root>

					<Card.Root>
						<Card.Header>
							<Card.Title class="flex items-center gap-2"><LogOut class="h-4 w-4" /> Active sessions</Card.Title>
							<Card.Description>
								Where this mailbox is signed in to webmail. Sign out any device you don't recognise or no longer use.
							</Card.Description>
						</Card.Header>
						<Card.Content>
							{#if !sessionsLoaded}
								<div class="space-y-2" aria-busy="true">
									<Skeleton class="h-14 w-full" /><Skeleton class="h-14 w-full" />
								</div>
							{:else if sessionsError}
								<Alert.Root variant="destructive">
									<Alert.Description class="flex flex-wrap items-center gap-2">
										{sessionsError}
										<Button variant="outline" size="sm" class="h-7" onclick={loadSessions}><RefreshCw class="h-3.5 w-3.5" /> Try again</Button>
									</Alert.Description>
								</Alert.Root>
							{:else if sortedSessions.length === 0}
								<p class="text-sm text-muted-foreground">No other sessions.</p>
							{:else}
								<ul class="divide-y rounded-lg border" data-testid="wm-sessions">
									{#each sortedSessions as sess (sess.id)}
										{@const ua = parseUserAgent(sess.user_agent)}
										{@const DeviceIcon = ua.device === 'mobile' ? Smartphone : ua.device === 'tablet' ? Tablet : Monitor}
										<li class="flex items-center gap-3 p-3" data-testid="wm-session" data-current={sess.current ? 'true' : 'false'}>
											<span class="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-muted">
												<DeviceIcon class="h-4 w-4 text-muted-foreground" />
											</span>
											<div class="min-w-0 flex-1">
												<p class="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-sm font-medium">
													<span class="truncate" title={sess.user_agent ?? ''}>{ua.label}</span>
													{#if sess.current}
														<span class="rounded-full bg-primary/10 px-2 py-px text-[11px] font-medium text-primary" data-testid="wm-session-current">This device</span>
													{/if}
												</p>
												{#if sess.opened_by}
													<p class="truncate text-xs text-amber-700 dark:text-amber-300" data-testid="wm-session-opened-by">
														Opened from the panel by {sess.opened_by}
													</p>
												{/if}
												<p class="truncate text-xs text-muted-foreground">
													{sess.ip ?? 'Unknown IP'} ·
													<span title={fullDate(sess.last_active_at)}>
														{sess.current ? 'Active now' : `Active ${relativeDate(sess.last_active_at)}`}
													</span>
													<span class="hidden sm:inline"> · Signed in {relativeDate(sess.created_at)}</span>
												</p>
											</div>
											{#if !sess.current}
												<Button
													variant="outline"
													size="sm"
													class="h-8 shrink-0"
													disabled={endingSession === sess.id}
													onclick={() => endSession(sess)}
													aria-label="Sign out {ua.label}{sess.ip ? ` (${sess.ip})` : ''}"
													data-testid="wm-session-end"
												>
													{#if endingSession === sess.id}<Loader2 class="h-3.5 w-3.5 animate-spin" />{/if}
													Sign out
												</Button>
											{/if}
										</li>
									{/each}
								</ul>
							{/if}
						</Card.Content>
						<Card.Footer class="flex-wrap justify-between gap-3">
							<p class="text-xs text-muted-foreground">Mail apps (IMAP) are not affected.</p>
							<Button variant="outline" onclick={() => (logoutAllOpen = true)} data-testid="wm-logout-all">Sign out everywhere</Button>
						</Card.Footer>
					</Card.Root>

					<MiramailApps refresh={appsRefresh} />
				</Tabs.Content>
			</Tabs.Root>
		</div>
	</div>
</div>

<ConfirmDialog
	bind:open={logoutAllOpen}
	title="Sign out everywhere?"
	description="Every webmail session of this mailbox ends, including this one. Mail apps (IMAP) are not affected."
	confirmLabel="Sign out everywhere"
	onConfirm={logoutAll}
/>
