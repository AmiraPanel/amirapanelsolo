<script lang="ts">
	import { mailboxQuotaView, quotaFormValue } from '$lib/utils/mailbox-quota';
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		Mail,
		MailOpen,
		Plus,
		Pencil,
		Trash2,
		Loader2,
		ShieldCheck,
		ShieldX,
		ShieldOff,
		RefreshCw,
		Copy,
		CheckCircle2,
		Forward
	} from '@lucide/svelte';
	import { cn } from '$lib/utils';
	import FeatureCard from '$lib/components/common/feature-card.svelte';
	import SearchInput from '$lib/components/common/search-input.svelte';
	import { auth, type User } from '$lib/stores/auth';
	import { domainsApi } from '$lib/api/domains';
	import { emailApi } from '$lib/api/email';
	import { webmailAppUrl } from '$lib/webmail/host';
	import { openWebmailSso } from '$lib/webmail/open-sso';
	import type {
		Domain,
		EmailAccount,
		EmailForwarder,
		DkimStatus,
		CreateEmailAccountRequest,
		UpdateEmailAccountRequest,
		CreateForwarderRequest
	} from '$lib/types';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import StatusBadge from '$lib/components/common/status-badge.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Input } from '$lib/components/ui/input';
	import PasswordInput from '$lib/components/common/password-input.svelte';
	import { Label } from '$lib/components/ui/label';
	import { Switch } from '$lib/components/ui/switch';
	import { Separator } from '$lib/components/ui/separator';
	import { Textarea } from '$lib/components/ui/textarea';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Tabs from '$lib/components/ui/tabs';
	import * as Select from '$lib/components/ui/select';
	import * as Dialog from '$lib/components/ui/dialog';

	// ── State ──────────────────────────────────────────────────────────
	let loading = $state(true);
	let domains: Domain[] = $state([]);
	let accountsByDomain = $state<Record<string, EmailAccount[]>>({});
	let currentUser: User | null = $state(null);
	let activeTab = $state('accounts');

	// Forwarders (lazy-loaded)
	let forwardersByDomain = $state<Record<string, EmailForwarder[]>>({});
	let forwardersLoaded = $state(false);
	let forwardersLoading = $state(false);

	// DKIM (lazy-loaded)
	let dkimByDomain = $state<Record<string, DkimStatus | null>>({});
	let dkimLoaded = $state(false);
	let dkimLoading = $state(false);

	// Email account dialog
	let emailAccountDialogOpen = $state(false);
	let emailAccountDialogMode = $state<'create' | 'edit'>('create');
	let emailEditAccount = $state<EmailAccount | null>(null);
	let emailEditDomainId = $state('');
	let emailAccountSaving = $state(false);
	let emailDeleteOpen = $state(false);
	let emailDeleteTarget = $state<{ account: EmailAccount; domainId: string } | null>(null);
	let emailAccountDeleting = $state(false);

	// Email account form
	let emailFormLocalPart = $state('');
	let emailFormPassword = $state('');
	let emailFormQuota = $state('500');
	let emailFormActive = $state(true);
	let emailFormCatchall = $state(false);
	let emailFormAutoresponder = $state(false);
	let emailFormAutoresponderSubject = $state('');
	let emailFormAutoresponderBody = $state('');
	let emailFormDomainId = $state('');

	// Forwarder dialog
	let fwdDialogOpen = $state(false);
	let fwdSaving = $state(false);
	let fwdDeleteOpen = $state(false);
	let fwdDeleteTarget = $state<{ fwd: EmailForwarder; domainId: string } | null>(null);
	let fwdDeleting = $state(false);
	let fwdFormLocalPart = $state('');
	let fwdFormDestination = $state('');
	let fwdFormDomainId = $state('');

	// DKIM
	let dkimGenerating = $state<string | null>(null);
	let dkimConfirmTarget = $state<string | null>(null);
	let dkimConfirmOpen = $state(false);
	let dkimViewDomain = $state<{ domain: string; selector: string; dns_record: string } | null>(null);
	let dkimViewOpen = $state(false);

	$effect(() => {
		const unsub = auth.subscribe((state) => {
			currentUser = state.user;
		});
		return unsub;
	});

	// Search
	let searchQuery = $state('');

	// ── Derived ────────────────────────────────────────────────────────
	let allAccounts = $derived(
		Object.entries(accountsByDomain).flatMap(([domainId, accounts]) =>
			accounts.map((a) => ({ ...a, _domainId: domainId }))
		)
	);
	let filteredAccounts = $derived(
		searchQuery.trim()
			? allAccounts.filter((a) => {
					const q = searchQuery.toLowerCase();
					return (
						a.email.toLowerCase().includes(q) ||
						getDomainName(a._domainId).toLowerCase().includes(q)
					);
				})
			: allAccounts
	);
	let allForwarders = $derived(
		Object.entries(forwardersByDomain).flatMap(([domainId, fwds]) =>
			fwds.map((f) => ({ ...f, _domainId: domainId }))
		)
	);
	let totalAccounts = $derived(allAccounts.length);
	let totalActive = $derived(allAccounts.filter((a) => a.is_active !== false).length);
	let totalForwarders = $derived(allForwarders.length);

	/**
	 * Fallback webmail base URL derived from the browser's current host.
	 *
	 * The panel is not necessarily served from `panel.<apex>` (it may be
	 * `cp.example.com`, `host.example.com`, ...), so strip whatever the first
	 * label happens to be rather than a literal "panel." prefix — and only when
	 * there is a label to strip (3+ labels). A bare apex or an IP literal is
	 * left alone; an IP has no apex to derive a webmail host from.
	 */
	function deriveWebmailUrl(hostname: string): string {
		if (!hostname) return '';
		// IPv4 literal or bracketed/colon IPv6 — no domain to derive from.
		if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':')) return '';
		const labels = hostname.split('.');
		const apex = labels.length >= 3 ? labels.slice(1).join('.') : hostname;
		return `https://webmail.${apex}`;
	}

	// Webmail base URL for this install. The server value (panel settings) is
	// authoritative; this derivation is only a fallback until it loads.
	let webmailUrl = $state(
		typeof window !== 'undefined' ? deriveWebmailUrl(window.location.hostname) : ''
	);

	async function loadWebmailUrl() {
		try {
			const res = await fetch('/api/v1/branding/panel-urls');
			if (res.ok) {
				const data = await res.json();
				if (data.webmail_url) webmailUrl = data.webmail_url.replace(/\/+$/, '');
			}
		} catch {
			// keep the derived fallback
		}
	}

	// ── Data loading ───────────────────────────────────────────────────
	onMount(async () => {
		loadWebmailUrl();
		try {
			domains = currentUser?.role === 'admin' ? await domainsApi.listAll() : await domainsApi.listMine();
			const results = await Promise.all(
				domains.map(async (d) => {
					try {
						const accounts = await emailApi.listAccounts(d.id);
						return { domainId: d.id, accounts };
					} catch {
						return { domainId: d.id, accounts: [] };
					}
				})
			);
			const map: Record<string, EmailAccount[]> = {};
			for (const r of results) {
				map[r.domainId] = r.accounts;
			}
			accountsByDomain = map;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load email data');
		} finally {
			loading = false;
		}
	});

	// Lazy-load forwarders when tab activated
	$effect(() => {
		if (activeTab === 'forwarders' && !forwardersLoaded && !forwardersLoading && domains.length > 0) {
			loadForwarders();
		}
	});

	// Lazy-load DKIM when tab activated
	$effect(() => {
		if (activeTab === 'deliverability' && !dkimLoaded && !dkimLoading && domains.length > 0) {
			loadDkim();
		}
	});

	async function loadForwarders() {
		forwardersLoading = true;
		try {
			const results = await Promise.all(
				domains.map(async (d) => {
					try {
						const fwds = await emailApi.listForwarders(d.id);
						return { domainId: d.id, fwds };
					} catch {
						return { domainId: d.id, fwds: [] };
					}
				})
			);
			const map: Record<string, EmailForwarder[]> = {};
			for (const r of results) {
				map[r.domainId] = r.fwds;
			}
			forwardersByDomain = map;
			forwardersLoaded = true;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load forwarders');
		} finally {
			forwardersLoading = false;
		}
	}

	async function loadDkim() {
		dkimLoading = true;
		try {
			const results = await Promise.all(
				domains.map(async (d) => {
					try {
						const dkim = await emailApi.getDkim(d.id);
						return { domainId: d.id, dkim };
					} catch {
						return { domainId: d.id, dkim: null };
					}
				})
			);
			const map: Record<string, DkimStatus | null> = {};
			for (const r of results) {
				map[r.domainId] = r.dkim;
			}
			dkimByDomain = map;
			dkimLoaded = true;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load DKIM status');
		} finally {
			dkimLoading = false;
		}
	}

	function getDomainName(domainId: string): string {
		return domains.find((d) => d.id === domainId)?.domain ?? domainId;
	}

	// ── Email Account Actions ──────────────────────────────────────────
	function openEmailCreateDialog() {
		emailAccountDialogMode = 'create';
		emailEditAccount = null;
		emailEditDomainId = '';
		emailFormLocalPart = '';
		emailFormPassword = '';
		emailFormQuota = '500';
		emailFormActive = true;
		emailFormCatchall = false;
		emailFormAutoresponder = false;
		emailFormAutoresponderSubject = '';
		emailFormAutoresponderBody = '';
		emailFormDomainId = domains.length > 0 ? domains[0].id : '';
		emailAccountDialogOpen = true;
	}

	function openEmailEditDialog(account: EmailAccount & { _domainId: string }) {
		emailAccountDialogMode = 'edit';
		emailEditAccount = account;
		emailEditDomainId = account._domainId;
		emailFormLocalPart = account.email.split('@')[0] ?? '';
		emailFormPassword = '';
		emailFormQuota = quotaFormValue(account.quota_mb);
		emailFormActive = account.is_active ?? true;
		emailFormCatchall = account.catchall ?? false;
		emailFormAutoresponder = account.autoresponder_enabled ?? false;
		emailFormAutoresponderSubject = account.autoresponder_subject ?? '';
		emailFormAutoresponderBody = account.autoresponder_body ?? '';
		emailFormDomainId = account._domainId;
		emailAccountDialogOpen = true;
	}

	async function handleEmailAccountSave() {
		if (emailAccountSaving) return;

		const targetDomainId = emailAccountDialogMode === 'create' ? emailFormDomainId : emailEditDomainId;
		const targetDomain = domains.find((d) => d.id === targetDomainId);
		if (!targetDomain) {
			toast.error('Please select a domain');
			return;
		}

		if (emailAccountDialogMode === 'create') {
			if (!emailFormLocalPart.trim() || !emailFormPassword.trim()) {
				toast.error('Email address and password are required');
				return;
			}
			const local = emailFormLocalPart.trim();
			if (!/^[a-zA-Z0-9._+-]+$/.test(local) || local.includes('..') || local.length > 64) {
				toast.error('Email local-part can only contain letters, numbers, dots, hyphens, underscores, and plus signs');
				return;
			}
			if (emailFormPassword.length < 8) {
				toast.error('Password must be at least 8 characters');
				return;
			}
		} else {
			if (emailFormPassword.trim() && emailFormPassword.trim().length < 8) {
				toast.error('Password must be at least 8 characters');
				return;
			}
		}

		emailAccountSaving = true;
		try {
			const parsedQuota = parseInt(emailFormQuota);
			const quotaValue = isNaN(parsedQuota) ? undefined : parsedQuota;

			if (emailAccountDialogMode === 'create') {
				const data: CreateEmailAccountRequest = {
					email: `${emailFormLocalPart.trim()}@${targetDomain.domain}`,
					password: emailFormPassword,
					quota_mb: quotaValue
				};
				const account = await emailApi.createAccount(targetDomainId, data);
				accountsByDomain = {
					...accountsByDomain,
					[targetDomainId]: [...(accountsByDomain[targetDomainId] ?? []), account]
				};
				toast.success('Email account created');
			} else if (emailEditAccount) {
				const data: UpdateEmailAccountRequest = {
					password: emailFormPassword.trim() || undefined,
					quota_mb: quotaValue,
					is_active: emailFormActive,
					catchall: emailFormCatchall,
					autoresponder_enabled: emailFormAutoresponder,
					autoresponder_subject: emailFormAutoresponder ? emailFormAutoresponderSubject.trim() || undefined : undefined,
					autoresponder_body: emailFormAutoresponder ? emailFormAutoresponderBody.trim() || undefined : undefined
				};
				const updated = await emailApi.updateAccount(targetDomainId, emailEditAccount.id, data);
				accountsByDomain = {
					...accountsByDomain,
					[targetDomainId]: (accountsByDomain[targetDomainId] ?? []).map((a) =>
						a.id === updated.id ? updated : a
					)
				};
				toast.success('Email account updated');
			}
			emailAccountDialogOpen = false;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to save email account');
		} finally {
			emailAccountSaving = false;
		}
	}

	function confirmDeleteEmail(account: EmailAccount & { _domainId: string }) {
		emailDeleteTarget = { account, domainId: account._domainId };
		emailDeleteOpen = true;
	}

	async function handleDeleteEmail() {
		if (!emailDeleteTarget || emailAccountDeleting) return;
		emailAccountDeleting = true;
		try {
			await emailApi.deleteAccount(emailDeleteTarget.domainId, emailDeleteTarget.account.id);
			accountsByDomain = {
				...accountsByDomain,
				[emailDeleteTarget.domainId]: (accountsByDomain[emailDeleteTarget.domainId] ?? []).filter(
					(a) => a.id !== emailDeleteTarget!.account.id
				)
			};
			toast.success('Email account deleted');
			emailDeleteTarget = null;
			emailDeleteOpen = false;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete email account');
		} finally {
			emailAccountDeleting = false;
		}
	}

	// ── Forwarder Actions ──────────────────────────────────────────────
	function openFwdCreateDialog() {
		fwdFormLocalPart = '';
		fwdFormDestination = '';
		fwdFormDomainId = domains.length > 0 ? domains[0].id : '';
		fwdDialogOpen = true;
	}

	async function handleFwdSave() {
		if (fwdSaving) return;
		const targetDomain = domains.find((d) => d.id === fwdFormDomainId);
		if (!targetDomain) {
			toast.error('Please select a domain');
			return;
		}
		if (!fwdFormLocalPart.trim() || !fwdFormDestination.trim()) {
			toast.error('Source and destination are required');
			return;
		}
		const fwdLocal = fwdFormLocalPart.trim();
		if (!/^[a-zA-Z0-9._+-]+$/.test(fwdLocal) || fwdLocal.includes('..') || fwdLocal.length > 64) {
			toast.error('Source address can only contain letters, numbers, dots, hyphens, underscores, and plus signs');
			return;
		}
		const dest = fwdFormDestination.trim();
		if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(dest)) {
			toast.error('Destination must be a valid email address');
			return;
		}

		fwdSaving = true;
		try {
			const data: CreateForwarderRequest = {
				source_email: `${fwdLocal}@${targetDomain.domain}`,
				destination_email: dest
			};
			const fwd = await emailApi.createForwarder(fwdFormDomainId, data);
			forwardersByDomain = {
				...forwardersByDomain,
				[fwdFormDomainId]: [...(forwardersByDomain[fwdFormDomainId] ?? []), fwd]
			};
			toast.success('Forwarder created');
			fwdDialogOpen = false;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to create forwarder');
		} finally {
			fwdSaving = false;
		}
	}

	function confirmDeleteFwd(fwd: EmailForwarder & { _domainId: string }) {
		fwdDeleteTarget = { fwd, domainId: fwd._domainId };
		fwdDeleteOpen = true;
	}

	async function handleDeleteFwd() {
		if (!fwdDeleteTarget || fwdDeleting) return;
		fwdDeleting = true;
		try {
			await emailApi.deleteForwarder(fwdDeleteTarget.domainId, fwdDeleteTarget.fwd.id);
			forwardersByDomain = {
				...forwardersByDomain,
				[fwdDeleteTarget.domainId]: (forwardersByDomain[fwdDeleteTarget.domainId] ?? []).filter(
					(f) => f.id !== fwdDeleteTarget!.fwd.id
				)
			};
			toast.success('Forwarder deleted');
			fwdDeleteTarget = null;
			fwdDeleteOpen = false;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete forwarder');
		} finally {
			fwdDeleting = false;
		}
	}

	// ── DKIM Actions ───────────────────────────────────────────────────
	function handleDkimClick(domainId: string) {
		const dkim = dkimByDomain[domainId];
		if (dkim?.has_dkim) {
			dkimConfirmTarget = domainId;
			dkimConfirmOpen = true;
		} else {
			handleGenerateDkim(domainId);
		}
	}

	async function handleGenerateDkim(domainId: string) {
		if (dkimGenerating) return;
		dkimGenerating = domainId;
		dkimConfirmOpen = false;
		try {
			const dkim = await emailApi.generateDkim(domainId);
			dkimByDomain = { ...dkimByDomain, [domainId]: dkim };
			toast.success('DKIM key generated successfully');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to generate DKIM key');
		} finally {
			dkimGenerating = null;
		}
	}

	function viewDkimDns(domainId: string) {
		const dkim = dkimByDomain[domainId];
		if (!dkim?.has_dkim) return;
		dkimViewDomain = {
			domain: getDomainName(domainId),
			selector: dkim.selector ?? 'default',
			dns_record: dkim.dns_record ?? ''
		};
		dkimViewOpen = true;
	}

	async function copyToClipboard(text: string) {
		try {
			await navigator.clipboard.writeText(text);
			toast.success('Copied to clipboard');
		} catch {
			toast.error('Failed to copy');
		}
	}
</script>

<svelte:head>
	<title>{pageTitle('Email Accounts', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Email Accounts"
		description="Manage email accounts, forwarders, and deliverability across all your domains."
	/>

	{#if loading}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
			{#each Array(4) as _, i (i)}
				<Skeleton class="h-24 w-full" />
			{/each}
		</div>
		<Skeleton class="h-64 w-full" />
	{:else}
		<!-- Feature Navigation Cards -->
		<div class="grid gap-4 sm:grid-cols-3">
			<FeatureCard
				title="Email Accounts"
				icon={Mail}
				iconColor="text-blue-500"
				iconBg="bg-blue-500/10"
				count={totalAccounts}
				description="{totalActive} active"
				active={activeTab === 'accounts'}
				onclick={() => (activeTab = 'accounts')}
			/>
			<FeatureCard
				title="Forwarders"
				icon={Forward}
				iconColor="text-emerald-500"
				iconBg="bg-emerald-500/10"
				count={forwardersLoaded ? totalForwarders : null}
				description="{domains.length} domain{domains.length !== 1 ? 's' : ''}"
				active={activeTab === 'forwarders'}
				onclick={() => (activeTab = 'forwarders')}
			/>
			<FeatureCard
				title="Deliverability"
				icon={ShieldCheck}
				iconColor="text-purple-500"
				iconBg="bg-purple-500/10"
				count={domains.length}
				description="DKIM management"
				active={activeTab === 'deliverability'}
				onclick={() => (activeTab = 'deliverability')}
			/>
		</div>

		<!-- Sub-tabs -->
		<Tabs.Root bind:value={activeTab}>
			<Tabs.List>
				<Tabs.Trigger value="accounts">
					<Mail class="mr-2 h-4 w-4" />
					Accounts
				</Tabs.Trigger>
				<Tabs.Trigger value="forwarders">
					<Forward class="mr-2 h-4 w-4" />
					Forwarders
				</Tabs.Trigger>
				<Tabs.Trigger value="deliverability">
					<ShieldCheck class="mr-2 h-4 w-4" />
					Deliverability
				</Tabs.Trigger>
			</Tabs.List>

			<!-- ═══ Accounts Tab ═══ -->
			<Tabs.Content value="accounts">
				{#if totalAccounts === 0}
					<EmptyState
						icon={Mail}
						title="No email accounts"
						description="Create your first email account to get started."
					>
						{#snippet actions()}
							<Button onclick={openEmailCreateDialog}>
								<Plus class="mr-2 h-4 w-4" />
								Create Account
							</Button>
						{/snippet}
					</EmptyState>
				{:else}
					<Card.Root>
						<Card.Header>
							<div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
								<div>
									<Card.Title>All Email Accounts</Card.Title>
									<Card.Description>
										Email accounts across all your domains.
									</Card.Description>
								</div>
								<div class="flex flex-wrap items-center gap-2">
									<div class="w-full sm:w-56">
										<SearchInput bind:value={searchQuery} placeholder="Search accounts..." />
									</div>
									<Button onclick={openEmailCreateDialog}>
										<Plus class="mr-2 h-4 w-4" />
										Create Account
									</Button>
								</div>
							</div>
						</Card.Header>
						<Card.Content>
							<div class="rounded-md border overflow-x-auto">
								<Table.Root>
									<Table.Header>
										<Table.Row>
											<Table.Head>Email</Table.Head>
											<Table.Head>Domain</Table.Head>
											<Table.Head>Storage</Table.Head>
											<Table.Head>Status</Table.Head>
											<Table.Head class="min-w-[180px]">Actions</Table.Head>
										</Table.Row>
									</Table.Header>
									<Table.Body>
										{#each filteredAccounts as account (account.id)}
											{@const q = mailboxQuotaView(account.quota_mb, account.used_mb)}
											<Table.Row>
												<Table.Cell class="font-medium">
													{account.email}
												</Table.Cell>
												<Table.Cell>
													<Badge variant="outline">{getDomainName(account._domainId)}</Badge>
												</Table.Cell>
												<Table.Cell>
													<div class="w-32 space-y-1">
														<div class="flex items-center justify-between gap-2 text-xs text-muted-foreground">
															<span class="font-medium">{q.used}</span>
															<span>{q.unlimited ? 'Unlimited' : `${q.limit} · ${q.pct}%`}</span>
														</div>
														{#if !q.unlimited}
															<div class="h-1.5 w-full overflow-hidden rounded-full bg-secondary">
																<div
																	class={cn(
																		'h-full rounded-full transition-all',
																		q.pct < 60 ? 'bg-emerald-500' : q.pct < 80 ? 'bg-amber-500' : 'bg-red-500'
																	)}
																	style="width: {Math.max(q.pct, 1)}%"
																></div>
															</div>
														{/if}
													</div>
												</Table.Cell>
												<Table.Cell>
													<StatusBadge status={account.is_active !== false ? 'active' : 'suspended'} />
												</Table.Cell>
												<Table.Cell>
													<div class="flex items-center gap-1">
														<Button
															variant="ghost"
															size="icon"
															class="h-8 w-8"
															onclick={() => openEmailEditDialog(account)}
														>
															<Pencil class="h-4 w-4" />
															<span class="sr-only">Edit</span>
														</Button>
														<Button
															variant="ghost"
															size="icon"
															class="h-8 w-8 text-destructive hover:text-destructive"
															onclick={() => confirmDeleteEmail(account)}
														>
															<Trash2 class="h-4 w-4" />
															<span class="sr-only">Delete</span>
														</Button>
														<Button
															variant="ghost"
															size="sm"
															disabled={account.is_active === false}
															title={account.is_active === false ? 'Enable the mailbox to open webmail' : 'Open webmail without a password'}
															aria-label="Open webmail for {account.email} (opens in new tab)"
															onclick={() => openWebmailSso(account._domainId, account.id, account.email)}
															data-testid="mail-open-webmail"
														>
															<MailOpen class="mr-1 h-3.5 w-3.5" />
															Open webmail
														</Button>
														{#if webmailUrl}
															<a
																href={webmailAppUrl(webmailUrl, `/webmail/login?email=${encodeURIComponent(account.email)}`)}
																target="_blank"
																rel="noopener noreferrer"
																class="whitespace-nowrap px-1 text-xs text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
																aria-label="Log in to webmail for {account.email} with a password (opens in new tab)"
																data-testid="mail-webmail-password"
															>
																Log in with password
															</a>
														{/if}
													</div>
												</Table.Cell>
											</Table.Row>
										{/each}
										{#if filteredAccounts.length === 0 && searchQuery.trim()}
											<Table.Row>
												<Table.Cell colspan={5} class="py-6 text-center text-sm text-muted-foreground">
													No accounts matching "{searchQuery}"
												</Table.Cell>
											</Table.Row>
										{/if}
									</Table.Body>
								</Table.Root>
							</div>
						</Card.Content>
					</Card.Root>
				{/if}
			</Tabs.Content>

			<!-- ═══ Forwarders Tab ═══ -->
			<Tabs.Content value="forwarders">
				{#if forwardersLoading}
					<div class="space-y-4">
						<Skeleton class="h-48 w-full" />
					</div>
				{:else if allForwarders.length === 0}
					<EmptyState
						icon={Forward}
						title="No forwarders"
						description="Create an email forwarder to redirect mail to another address."
					>
						{#snippet actions()}
							<Button onclick={openFwdCreateDialog}>
								<Plus class="mr-2 h-4 w-4" />
								Create Forwarder
							</Button>
						{/snippet}
					</EmptyState>
				{:else}
					<Card.Root>
						<Card.Header>
							<div class="flex items-center justify-between">
								<div>
									<Card.Title>Email Forwarders</Card.Title>
									<Card.Description>
										Forward emails from one address to another.
									</Card.Description>
								</div>
								<Button onclick={openFwdCreateDialog}>
									<Plus class="mr-2 h-4 w-4" />
									Create Forwarder
								</Button>
							</div>
						</Card.Header>
						<Card.Content>
							<div class="rounded-md border overflow-x-auto">
								<Table.Root>
									<Table.Header>
										<Table.Row>
											<Table.Head>Source</Table.Head>
											<Table.Head>Destination</Table.Head>
											<Table.Head>Domain</Table.Head>
											<Table.Head class="w-[100px]">Actions</Table.Head>
										</Table.Row>
									</Table.Header>
									<Table.Body>
										{#each allForwarders as fwd (fwd.id)}
											<Table.Row>
												<Table.Cell class="font-mono text-sm">
													{fwd.source_email}
												</Table.Cell>
												<Table.Cell class="font-mono text-sm">
													{fwd.destination_email}
												</Table.Cell>
												<Table.Cell>
													<Badge variant="outline">{getDomainName(fwd._domainId)}</Badge>
												</Table.Cell>
												<Table.Cell>
													<Button
														variant="ghost"
														size="icon"
														class="h-8 w-8 text-destructive hover:text-destructive"
														onclick={() => confirmDeleteFwd(fwd)}
													>
														<Trash2 class="h-4 w-4" />
														<span class="sr-only">Delete</span>
													</Button>
												</Table.Cell>
											</Table.Row>
										{/each}
									</Table.Body>
								</Table.Root>
							</div>
						</Card.Content>
					</Card.Root>
				{/if}
			</Tabs.Content>

			<!-- ═══ Deliverability Tab (DKIM) ═══ -->
			<Tabs.Content value="deliverability">
				{#if dkimLoading}
					<div class="space-y-4">
						<Skeleton class="h-48 w-full" />
					</div>
				{:else if domains.length === 0}
					<EmptyState
						icon={ShieldCheck}
						title="No domains"
						description="Add domains to manage email deliverability."
					/>
				{:else}
					<Card.Root>
						<Card.Header>
							<Card.Title>Email Deliverability (DKIM)</Card.Title>
							<Card.Description>
								DomainKeys Identified Mail helps prevent email spoofing and improves deliverability.
							</Card.Description>
						</Card.Header>
						<Card.Content>
							<div class="rounded-md border overflow-x-auto">
								<Table.Root>
									<Table.Header>
										<Table.Row>
											<Table.Head>Domain</Table.Head>
											<Table.Head>DKIM Status</Table.Head>
											<Table.Head>Selector</Table.Head>
											<Table.Head class="w-[200px]">Actions</Table.Head>
										</Table.Row>
									</Table.Header>
									<Table.Body>
										{#each domains as d (d.id)}
											{@const dkim = dkimByDomain[d.id]}
											<Table.Row>
												<Table.Cell class="font-medium">{d.domain}</Table.Cell>
												<Table.Cell>
													{#if dkim?.has_dkim}
														<Badge variant="default" class="bg-emerald-500">
															<ShieldCheck class="mr-1 h-3 w-3" />
															Enabled
														</Badge>
													{:else}
														<Badge variant="outline">
															<ShieldX class="mr-1 h-3 w-3" />
															Not Set
														</Badge>
													{/if}
												</Table.Cell>
												<Table.Cell class="font-mono text-sm text-muted-foreground">
													{dkim?.selector ?? '-'}
												</Table.Cell>
												<Table.Cell>
													<div class="flex items-center gap-1">
														{#if dkim?.has_dkim}
															<Button
																variant="outline"
																size="sm"
																onclick={() => viewDkimDns(d.id)}
															>
																View DNS
															</Button>
															<Button
																variant="ghost"
																size="sm"
																onclick={() => handleDkimClick(d.id)}
																disabled={dkimGenerating === d.id}
															>
																{#if dkimGenerating === d.id}
																	<Loader2 class="mr-1 h-3.5 w-3.5 animate-spin" />
																{:else}
																	<RefreshCw class="mr-1 h-3.5 w-3.5" />
																{/if}
																Regenerate
															</Button>
														{:else}
															<Button
																size="sm"
																onclick={() => handleDkimClick(d.id)}
																disabled={dkimGenerating === d.id}
															>
																{#if dkimGenerating === d.id}
																	<Loader2 class="mr-1 h-3.5 w-3.5 animate-spin" />
																	Generating...
																{:else}
																	Generate DKIM
																{/if}
															</Button>
														{/if}
													</div>
												</Table.Cell>
											</Table.Row>
										{/each}
									</Table.Body>
								</Table.Root>
							</div>
						</Card.Content>
					</Card.Root>
				{/if}
			</Tabs.Content>
		</Tabs.Root>
	{/if}
</div>

<!-- ═══ Email Account Create/Edit Dialog ═══ -->
<Dialog.Root bind:open={emailAccountDialogOpen}>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>
				{emailAccountDialogMode === 'create' ? 'Create Email Account' : 'Edit Email Account'}
			</Dialog.Title>
			<Dialog.Description>
				{emailAccountDialogMode === 'create'
					? 'Set up a new email account.'
					: 'Update email account settings.'}
			</Dialog.Description>
		</Dialog.Header>

		<div class="grid gap-4 py-4">
			{#if emailAccountDialogMode === 'create'}
				<!-- Domain selector -->
				<div class="grid gap-2">
					<Label>Domain</Label>
					<Select.Root type="single" bind:value={emailFormDomainId}>
						<Select.Trigger class="w-full">
							{domains.find((d) => d.id === emailFormDomainId)?.domain ?? 'Select domain'}
						</Select.Trigger>
						<Select.Content>
							{#each domains as d (d.id)}
								<Select.Item value={d.id}>{d.domain}</Select.Item>
							{/each}
						</Select.Content>
					</Select.Root>
				</div>

				<!-- Email Address -->
				<div class="grid gap-2">
					<Label for="email-local">Email Address</Label>
					<div class="flex items-center gap-1">
						<Input
							id="email-local"
							placeholder="user"
							bind:value={emailFormLocalPart}
							class="flex-1"
						/>
						<span class="shrink-0 text-sm text-muted-foreground">
							@{domains.find((d) => d.id === emailFormDomainId)?.domain ?? ''}
						</span>
					</div>
				</div>
			{:else}
				<div class="grid gap-2">
					<Label>Email Address</Label>
					<Input value={emailEditAccount?.email ?? ''} disabled />
				</div>
			{/if}

			<!-- Password -->
			<div class="grid gap-2">
				<Label for="email-password">Password</Label>
				<PasswordInput
					id="email-password"
					placeholder={emailAccountDialogMode === 'edit' ? 'Leave blank to keep unchanged' : 'Enter password'}
					bind:value={emailFormPassword}
				/>
			</div>

			<!-- Quota -->
			<div class="grid gap-2">
				<Label for="email-quota">Quota (MB)</Label>
				<Input
					id="email-quota"
					type="number"
					min="0"
					placeholder="500"
					bind:value={emailFormQuota}
				/>
				<p class="text-xs text-muted-foreground">0 = unlimited.</p>
			</div>

			{#if emailAccountDialogMode === 'edit'}
				<Separator />

				<div class="flex items-center justify-between">
					<Label class="text-sm">Active</Label>
					<Switch bind:checked={emailFormActive} />
				</div>

				<div class="flex items-center justify-between">
					<Label class="text-sm">Catch-All</Label>
					<Switch bind:checked={emailFormCatchall} />
				</div>

				<Separator />

				<div class="flex items-center justify-between">
					<Label class="text-sm">Autoresponder</Label>
					<Switch bind:checked={emailFormAutoresponder} />
				</div>

				{#if emailFormAutoresponder}
					<div class="grid gap-2">
						<Label for="auto-subject">Subject</Label>
						<Input
							id="auto-subject"
							placeholder="Out of office"
							bind:value={emailFormAutoresponderSubject}
						/>
					</div>
					<div class="grid gap-2">
						<Label for="auto-body">Body</Label>
						<Textarea
							id="auto-body"
							placeholder="I am currently out of the office..."
							bind:value={emailFormAutoresponderBody}
							rows={4}
						/>
					</div>
				{/if}
			{/if}
		</div>

		<Dialog.Footer>
			<Button variant="outline" onclick={() => (emailAccountDialogOpen = false)}>Cancel</Button>
			<Button onclick={handleEmailAccountSave} disabled={emailAccountSaving}>
				{#if emailAccountSaving}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{/if}
				{emailAccountDialogMode === 'create' ? 'Create Account' : 'Save Changes'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Email Account Delete Confirmation -->
<ConfirmDialog
	bind:open={emailDeleteOpen}
	title="Delete Email Account"
	description="Are you sure you want to delete &quot;{emailDeleteTarget?.account.email ?? ''}&quot;? All emails in this mailbox will be permanently deleted."
	confirmLabel="Delete Account"
	onConfirm={handleDeleteEmail}
/>

<!-- ═══ Forwarder Create Dialog ═══ -->
<Dialog.Root bind:open={fwdDialogOpen}>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>Create Forwarder</Dialog.Title>
			<Dialog.Description>
				Forward emails from a source address to a destination address.
			</Dialog.Description>
		</Dialog.Header>

		<div class="grid gap-4 py-4">
			<!-- Domain selector -->
			<div class="grid gap-2">
				<Label>Domain</Label>
				<Select.Root type="single" bind:value={fwdFormDomainId}>
					<Select.Trigger class="w-full">
						{domains.find((d) => d.id === fwdFormDomainId)?.domain ?? 'Select domain'}
					</Select.Trigger>
					<Select.Content>
						{#each domains as d (d.id)}
							<Select.Item value={d.id}>{d.domain}</Select.Item>
						{/each}
					</Select.Content>
				</Select.Root>
			</div>

			<div class="grid gap-2">
				<Label for="fwd-source">Source</Label>
				<div class="flex items-center gap-1">
					<Input
						id="fwd-source"
						placeholder="info"
						bind:value={fwdFormLocalPart}
						class="flex-1"
					/>
					<span class="shrink-0 text-sm text-muted-foreground">
						@{domains.find((d) => d.id === fwdFormDomainId)?.domain ?? ''}
					</span>
				</div>
			</div>

			<div class="grid gap-2">
				<Label for="fwd-dest">Destination</Label>
				<Input
					id="fwd-dest"
					type="email"
					placeholder="user@example.com"
					bind:value={fwdFormDestination}
				/>
			</div>
		</div>

		<Dialog.Footer>
			<Button variant="outline" onclick={() => (fwdDialogOpen = false)}>Cancel</Button>
			<Button onclick={handleFwdSave} disabled={fwdSaving}>
				{#if fwdSaving}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{/if}
				Create Forwarder
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Forwarder Delete Confirmation -->
<ConfirmDialog
	bind:open={fwdDeleteOpen}
	title="Delete Forwarder"
	description="Are you sure you want to delete the forwarder from &quot;{fwdDeleteTarget?.fwd.source_email ?? ''}&quot; to &quot;{fwdDeleteTarget?.fwd.destination_email ?? ''}&quot;?"
	confirmLabel="Delete Forwarder"
	onConfirm={handleDeleteFwd}
/>

<!-- ═══ DKIM Regenerate Confirmation ═══ -->
<ConfirmDialog
	bind:open={dkimConfirmOpen}
	title="Regenerate DKIM Key"
	description="This will replace the existing DKIM key. Email authentication may be disrupted until DNS records propagate. Are you sure?"
	confirmLabel="Regenerate"
	onConfirm={() => { if (dkimConfirmTarget) handleGenerateDkim(dkimConfirmTarget); }}
/>

<!-- ═══ DKIM DNS Record Viewer Dialog ═══ -->
<Dialog.Root bind:open={dkimViewOpen}>
	<Dialog.Content class="sm:max-w-2xl">
		<Dialog.Header>
			<Dialog.Title>DKIM DNS Record — {dkimViewDomain?.domain}</Dialog.Title>
			<Dialog.Description>
				Add this TXT record to your DNS zone to enable DKIM verification.
			</Dialog.Description>
		</Dialog.Header>

		{#if dkimViewDomain}
			<div class="space-y-4 py-4">
				<div class="space-y-2">
					<p class="text-sm font-medium">Record Name</p>
					<div class="flex items-center gap-2">
						<code class="flex-1 rounded bg-muted px-3 py-2 text-sm">
							{dkimViewDomain.selector}._domainkey.{dkimViewDomain.domain}
						</code>
						<Button
							variant="ghost"
							size="icon"
							onclick={() => copyToClipboard(`${dkimViewDomain?.selector}._domainkey.${dkimViewDomain?.domain}`)}
						>
							<Copy class="h-4 w-4" />
						</Button>
					</div>
				</div>

				<div class="space-y-2">
					<p class="text-sm font-medium">Record Type</p>
					<code class="block rounded bg-muted px-3 py-2 text-sm">TXT</code>
				</div>

				<div class="space-y-2">
					<p class="text-sm font-medium">Record Value</p>
					<div class="flex items-start gap-2">
						<code class="flex-1 rounded bg-muted px-3 py-2 text-sm break-all">
							{dkimViewDomain.dns_record}
						</code>
						<Button
							variant="ghost"
							size="icon"
							onclick={() => copyToClipboard(dkimViewDomain?.dns_record ?? '')}
						>
							<Copy class="h-4 w-4" />
						</Button>
					</div>
				</div>
			</div>
		{/if}

		<Dialog.Footer>
			<Button variant="outline" onclick={() => (dkimViewOpen = false)}>Close</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>
