<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { IS_COMMUNITY, SOURCE_URL, isFullOnlyPath, fullOnlyFeature } from '$lib/edition';
	// Solo Full parts of the shell (the Community export replaces both with
	// counterparts: LicenseGate only renders the page, AiAssistant nothing).
	import LicenseGate from '$lib/components/license/license-gate.svelte';
	import AiAssistant from '$lib/components/ai/ai-assistant.svelte';
	import VariantUnavailable from '$lib/components/common/variant-unavailable.svelte';
	import { ApiRequestError } from '$lib/api/client';
	import {
		getWebServer,
		fetchWebServer,
		variantFeatureForPath,
		WEB_SERVER_EVENT,
		SWITCH_RUNNING_EVENT,
		type WebServerInfo
	} from '$lib/stores/web-server';
	import { auth, type User } from '$lib/stores/auth';
	import { branding, type BrandingState } from '$lib/stores/branding';
	import { Toaster } from '$lib/components/ui/sonner';
	import { monitoringApi } from '$lib/api/monitoring';
	import {
		SidebarProvider,
		Sidebar,
		SidebarContent,
		SidebarHeader,
		SidebarFooter,
		SidebarGroup,
		SidebarGroupLabel,
		SidebarGroupContent,
		SidebarMenu,
		SidebarMenuItem,
		SidebarMenuButton,
		SidebarMenuSub,
		SidebarMenuSubItem,
		SidebarMenuSubButton,
		SidebarSeparator,
		SidebarInset,
		SidebarTrigger,
		SidebarRail
	} from '$lib/components/ui/sidebar';
	import * as Collapsible from '$lib/components/ui/collapsible';
	import { Separator } from '$lib/components/ui/separator';
	import { Button } from '$lib/components/ui/button';
	import * as Avatar from '$lib/components/ui/avatar';
	import * as DropdownMenu from '$lib/components/ui/dropdown-menu';
	import ThemeToggle from '$lib/components/common/theme-toggle.svelte';
	import VersionBadge from '$lib/components/common/version-badge.svelte';
	import {
		LayoutDashboard,
		Globe,
		Mail,
		MailOpen,
		Database,
		FolderOpen,
		Terminal,
		Blocks,
		Rocket,
		Network,
		Shield,
		Clock,
		Archive,
		Flame,
		Activity,
		BarChart3,
		Settings,
		Bell,
		LogOut,
		UserCog,
		Server,
		ChevronUp,
		ChevronRight,
		FileText,
		ExternalLink,
		Inbox,
		ScrollText,
		ShieldAlert,
		KeyRound,
		ArrowRightLeft,
		FileWarning,
		Link2Off,
		Link2,
		Lock,
		Key,
		Zap,
		Hexagon,
		HardDrive,
		ShieldCheck,
		Bug,
		ClipboardCheck,
		Scan,
		Ban,
		Bot,
		MailWarning,
		DatabaseZap,
		BarChart2,
		Timer,
		Gauge,
		Filter,
		MapPin,
		Send,
		SearchCheck,
		FolderCog,
		Container,
		CloudUpload,
		Upload,
		Cloud,
		Plug,
		Crown,
		Radio,
		Power,
		Radar,
		ListChecks,
		PackageCheck,
		ServerCog
	} from '@lucide/svelte';
	import type { Snippet, Component } from 'svelte';

	let { children }: { children: Snippet } = $props();

	// Navigation items
	interface NavItem {
		title: string;
		href: string;
		icon: Component;
		external?: boolean;
		/** Solo Full only; hidden in the Community edition. */
		fullOnly?: boolean;
	}

	interface NavGroup {
		label: string;
		icon?: Component;
		items: NavItem[];
		collapsible?: boolean;
	}

	// ── Solo navigation (single-user, all features enabled) ────────────
	const soloNav: NavGroup[] = [
		{
			label: 'Overview',
			items: [{ title: 'Dashboard', href: '/', icon: LayoutDashboard }]
		},
		{
			label: 'Hosting',
			icon: Globe,
			collapsible: true,
			items: [
				{ title: 'Domains', href: '/domains', icon: Globe },
				{ title: 'DNS Zone Editor', href: '/dns', icon: Network },
				{ title: 'Cloudflare', href: '/admin/cloudflare', icon: Cloud },
				{ title: 'SSL/TLS', href: '/ssl', icon: Shield },
				{ title: 'Databases', href: '/databases', icon: Database },
				{ title: 'Files', href: '/files', icon: FolderOpen },
				{ title: 'Terminal', href: '/terminal', icon: Terminal },
				{ title: 'Deploy', href: '/deploy', icon: Upload },
				{ title: 'WordPress', href: '/wordpress', icon: Blocks },
				{ title: 'Laravel', href: '/laravel', icon: Hexagon },
				{ title: 'PHP Tools', href: '/php-tools', icon: Zap },
				{ title: 'Apps', href: '/apps', icon: Rocket },
				{ title: 'Docker', href: '/docker', icon: Container },
				{ title: 'Cron Jobs', href: '/cron', icon: Clock },
				{ title: 'FTP Accounts', href: '/ftp', icon: Server },
				{ title: 'Redirects', href: '/redirects', icon: ArrowRightLeft },
				{ title: 'Error Pages', href: '/error-pages', icon: FileWarning },
				{ title: 'Hotlink Protection', href: '/hotlink-protection', icon: Link2Off },
				{ title: 'Directory Privacy', href: '/directory-privacy', icon: Lock },
				{ title: 'SSH Keys', href: '/ssh-keys', icon: Key }
			]
		},
		{
			label: 'Email',
			icon: Mail,
			collapsible: true,
			items: [
				{ title: 'Email Accounts', href: '/email', icon: Mail },
				{ title: 'Email Marketing', href: '/email/marketing', icon: Send, fullOnly: true }
			]
		},
		{
			label: 'Backups',
			icon: Archive,
			collapsible: true,
			items: [
				{ title: 'Backups', href: '/backups', icon: Archive },
				{ title: 'Backup Destinations', href: '/backups/destinations', icon: CloudUpload, fullOnly: true },
				{ title: 'Import from cPanel', href: '/admin/cpanel-import', icon: ArrowRightLeft, fullOnly: true },
				{ title: 'Move sites to Amira Pro', href: '/admin/cpanel-export', icon: ArrowRightLeft, fullOnly: true }
			]
		},
		{
			label: 'Security',
			icon: ShieldCheck,
			collapsible: true,
			items: [
				{ title: 'Security Dashboard', href: '/admin/security', icon: ShieldCheck },
				{ title: 'AI Actions', href: '/admin/security/ai-actions', icon: ShieldAlert, fullOnly: true },
				{ title: 'Threat Map', href: '/admin/security/threat-map', icon: Radar },
				{ title: 'Security Checkup', href: '/admin/security/checkup', icon: ListChecks },
				{ title: 'WordPress Security', href: '/wordpress/security', icon: ShieldCheck, fullOnly: true },
				{ title: 'Firewall', href: '/firewall', icon: Flame },
				{ title: 'Virus Scanner', href: '/admin/security/virus-scanner', icon: Bug },
				{ title: 'Firewall Logs', href: '/admin/security/firewall-logs', icon: ScrollText },
				{ title: 'Lynis Audit', href: '/admin/security/lynis', icon: ClipboardCheck },
				{ title: 'Rootkit Scanner', href: '/admin/security/rootkit', icon: Scan },
				{ title: 'IP Blocklist', href: '/admin/security/ip-blocklist', icon: Ban },
				{ title: 'Bot Protection', href: '/admin/security/bot-protection', icon: Bot, fullOnly: true },
				{ title: 'WAF Rules', href: '/admin/security/waf', icon: ShieldAlert },
				{ title: 'PHP Hardening', href: '/admin/security/php-hardening', icon: ShieldCheck },
				{ title: 'RBL Monitor', href: '/admin/security/rbl', icon: MailWarning },
				{ title: 'Process Monitor', href: '/admin/security/process-monitor', icon: Activity },
				{ title: 'DB Scanner', href: '/admin/security/db-scanner', icon: DatabaseZap },
				{ title: 'Notifications', href: '/admin/security/notifications', icon: Bell }
			]
		},
		{
			label: 'Email Admin',
			icon: MailOpen,
			collapsible: true,
			items: [
				{ title: 'Mail Queue', href: '/admin/email/queue', icon: Inbox },
				{ title: 'Delivery Logs', href: '/admin/email/logs', icon: ScrollText },
				{ title: 'Mail Statistics', href: '/admin/email/statistics', icon: BarChart2 },
				{ title: 'Spam & Filters', href: '/admin/email/spam', icon: ShieldAlert },
				{ title: 'Sending Limits', href: '/admin/email/sending', icon: Gauge },
				{ title: 'Login Protection', href: '/admin/email/login-security', icon: ShieldCheck },
				{ title: 'DKIM Manager', href: '/admin/email/dkim', icon: KeyRound },
				{ title: 'Greylisting', href: '/admin/email/greylisting', icon: Timer },
				{ title: 'Domain Filters', href: '/admin/email/domain-filters', icon: Filter },
				{ title: 'Country Filters', href: '/admin/email/country-filters', icon: MapPin },
				{ title: 'View Relayers', href: '/admin/email/relayers', icon: Send },
				{ title: 'Sent Summary', href: '/admin/email/sent-summary', icon: ArrowRightLeft },
				{ title: 'Troubleshooter', href: '/admin/email/troubleshoot', icon: SearchCheck },
				{ title: 'Mailbox Repair', href: '/admin/email/mailbox-repair', icon: FolderCog },
				{ title: 'IP Pool', href: '/admin/email/ip-pool', icon: Network, fullOnly: true },
				{ title: 'MiraMail Link', href: '/admin/email/miramail', icon: Link2, fullOnly: true }
			]
		},
		{
			label: 'Server',
			icon: Server,
			collapsible: true,
			items: [
				{ title: 'Disk Usage', href: '/admin/disk-usage', icon: HardDrive },
				{ title: 'Monitoring', href: '/monitoring', icon: Activity },
				{ title: 'Analytics', href: '/admin/analytics', icon: BarChart3 },
				{ title: 'Live Traffic', href: '/admin/analytics/live', icon: Radio },
				{ title: 'Cache', href: '/admin/cache', icon: Zap },
				{ title: 'DDNS', href: '/admin/ddns', icon: Network },
				{ title: 'Reboot', href: '/admin/server', icon: Power },
				{ title: 'OS Updates', href: '/admin/server/updates', icon: PackageCheck },
				{ title: 'Web Server', href: '/admin/server/web-server', icon: ServerCog }
			]
		},
		{
			label: 'Administration',
			icon: Settings,
			collapsible: true,
			items: [
				{ title: 'MCP / AI Deploy', href: '/admin/mcp', icon: Plug },
				{ title: 'API Keys', href: '/admin/api-keys', icon: Key },
				{ title: 'Audit Log', href: '/admin/audit-log', icon: FileText },
				{ title: 'SSL Certificates', href: '/admin/ssl', icon: Shield },
				{ title: 'AI Security Guard', href: '/admin/ai-guard', icon: ShieldCheck, fullOnly: true },
				{ title: IS_COMMUNITY ? 'Upgrade to Full' : 'License', href: '/admin/license', icon: Crown },
				{ title: 'Settings', href: '/admin/settings', icon: Settings }
			]
		}
	];

	let currentUser = $state<User | null>(null);
	let brandingState = $state<BrandingState | null>(null);

	$effect(() => {
		const unsub = auth.subscribe((state) => {
			currentUser = state.user;
		});
		return unsub;
	});

	$effect(() => {
		const unsub = branding.subscribe((state) => {
			brandingState = state;
		});
		return unsub;
	});

	onMount(() => {
		branding.load();
	});

	// The Community edition leaves out the Solo Full pages (and any group that
	// would be left empty).
	let navGroups = IS_COMMUNITY
		? soloNav
				.map((group) => ({ ...group, items: group.items.filter((item) => !item.fullOnly) }))
				.filter((group) => group.items.length > 0)
		: soloNav;

	// The web server of this install. Nginx: null-like, nothing changes.
	// MiraServe (the default since 1.29.0): pages of features it does not
	// have show a notice instead, and a strip at the top says so.
	let webServer = $state<WebServerInfo | null>(null);
	let variantFeature = $derived(variantFeatureForPath(page.url.pathname, webServer));
	// A switch between the web servers runs: every page says so, and the
	// banner and greyed pages follow the new web server when it ends.
	let switchPoll: ReturnType<typeof setTimeout> | null = null;
	function watchSwitch() {
		if (switchPoll) return;
		const tick = async () => {
			switchPoll = null;
			try {
				const info = await fetchWebServer();
				if (info.switching) switchPoll = setTimeout(tick, 5000);
			} catch (err) {
				// Not this user's to ask (not an admin, outside the admin
				// allowlist): the notice goes; nothing more to follow.
				if (err instanceof ApiRequestError && (err.status === 401 || err.status === 403)) {
					webServer = webServer ? { ...webServer, switching: false } : webServer;
					return;
				}
				// The panel restarts during a switch (502, no answer): ask again.
				switchPoll = setTimeout(tick, 5000);
			}
		};
		switchPoll = setTimeout(tick, 3000);
	}
	onMount(() => {
		const onInfo = (e: Event) => {
			webServer = (e as CustomEvent<WebServerInfo>).detail;
			if (webServer?.switching) watchSwitch();
		};
		const onRunning = () => {
			webServer = webServer ? { ...webServer, switching: true } : webServer;
			watchSwitch();
		};
		window.addEventListener(WEB_SERVER_EVENT, onInfo);
		window.addEventListener(SWITCH_RUNNING_EVENT, onRunning);
		getWebServer().then((info) => {
			webServer = info;
			if (info.switching) watchSwitch();
		});
		return () => {
			window.removeEventListener(WEB_SERVER_EVENT, onInfo);
			window.removeEventListener(SWITCH_RUNNING_EVENT, onRunning);
			if (switchPoll) clearTimeout(switchPoll);
		};
	});

	// A Solo Full page opened in the Community edition (old bookmark, typed URL)
	// goes to the page that explains Solo Full instead.
	$effect(() => {
		if (IS_COMMUNITY && isFullOnlyPath(page.url.pathname)) {
			goto('/admin/license', { replaceState: true });
		}
	});

	// The sidebar item for the current page: the longest nav link that is the
	// path or a parent of it, so /admin/security/threat-map lights only
	// "Threat Map", not also "Security Dashboard" (/admin/security).
	const activeHref = $derived.by(() => {
		const path = page.url.pathname;
		let best = '';
		for (const g of navGroups) {
			for (const item of g.items) {
				if (item.external) continue;
				const h = item.href;
				const hit = h === '/' ? path === '/' : path === h || path.startsWith(h.endsWith('/') ? h : h + '/');
				if (hit && h.length > best.length) best = h;
			}
		}
		return best;
	});

	function isActive(href: string): boolean {
		return href === activeHref;
	}

	// Check if any item in a group is active (for auto-expanding collapsibles)
	function isGroupActive(group: NavGroup): boolean {
		return group.items.some((item) => !item.external && isActive(item.href));
	}

	function getUserInitials(user: User | null): string {
		if (!user) return '??';
		if (user.username) {
			return user.username.slice(0, 2).toUpperCase();
		}
		return user.email.slice(0, 2).toUpperCase();
	}

	// Alert count badge
	let alertCount = $state(0);

	onMount(() => {
		async function fetchAlertCount() {
			try {
				const result = await monitoringApi.alertsCount();
				alertCount = result.count;
			} catch {
				// Silently ignore — monitoring may not be available
			}
		}

		fetchAlertCount();
		const interval = setInterval(fetchAlertCount, 60000);
		return () => clearInterval(interval);
	});

	// Solo Full screens this license unlocks (official binary only; the
	// Community build has no such pages), from LicenseGate; the AI assistant
	// waits for the same answer.
	let fullFeatures = $state<Record<string, boolean> | null>(null);
	let featuresChecked = $state(false);

	/** Name of the page behind a Solo Full feature, for the lock card. */
	function lockedTitle(feature: string): string {
		return soloNav.flatMap((g) => g.items).find((i) => fullOnlyFeature(i.href) === feature)?.title ?? 'This page';
	}

	async function handleLogout() {
		await auth.logout();
	}

	/** Strip HTML tags and style-breakout sequences from custom CSS to prevent XSS. */
	function sanitizeCss(css: string): string {
		return css
			.replace(/<\/style\s*>/gi, '')
			.replace(/<style[^>]*>/gi, '')
			.replace(/<script[^>]*>[\s\S]*?<\/script\s*>/gi, '')
			.replace(/<[^>]+>/g, '');
	}
</script>

<svelte:head>
	{#if brandingState?.custom_css}
		{@html `<style>${sanitizeCss(brandingState.custom_css)}</style>`}
	{/if}
</svelte:head>

<SidebarProvider>
	<Sidebar collapsible="icon">
		<!-- Sidebar Header -->
		<SidebarHeader>
			<SidebarMenu>
				<SidebarMenuItem>
					<SidebarMenuButton size="lg" class="pointer-events-none">
						{#if brandingState?.logo_url}
							<img src={brandingState.logo_url} alt={brandingState.panel_name} class="size-8 rounded-lg object-contain" />
						{:else}
							<div
								class="flex aspect-square size-8 items-center justify-center rounded-lg bg-primary text-primary-foreground"
							>
								<Server class="size-4" />
							</div>
						{/if}
						<div class="grid flex-1 text-left text-sm leading-tight">
							<span class="truncate font-semibold">{brandingState?.panel_name ?? 'Amira Solo'}</span>
							<span class="truncate text-xs text-muted-foreground">{brandingState?.panel_description ?? 'VPS Control Panel'}</span>
						</div>
					</SidebarMenuButton>
				</SidebarMenuItem>
			</SidebarMenu>
		</SidebarHeader>

		<!-- Sidebar Content -->
		<SidebarContent>
			{#each navGroups as group, gi (group.label)}
				{#if gi > 0}
					<SidebarSeparator />
				{/if}
				<SidebarGroup>
					{#if group.collapsible && group.items.length > 1}
						<!-- Collapsible group with accordion -->
						<SidebarMenu>
							<Collapsible.Collapsible open={isGroupActive(group)} class="group/collapsible">
								<SidebarMenuItem>
									<Collapsible.CollapsibleTrigger>
										{#snippet child({ props })}
											<SidebarMenuButton tooltipContent={group.label}>
												{#snippet child({ props: buttonProps })}
													<button {...buttonProps} {...props}>
														{#if group.icon}
															{@const Icon = group.icon}<Icon />
														{/if}
														<span>{group.label}</span>
														<ChevronRight
															class="ml-auto transition-transform duration-200 group-data-[state=open]/collapsible:rotate-90"
														/>
													</button>
												{/snippet}
											</SidebarMenuButton>
										{/snippet}
									</Collapsible.CollapsibleTrigger>
									<Collapsible.CollapsibleContent>
										<SidebarMenuSub>
											{#each group.items as item (item.href)}
												<SidebarMenuSubItem>
													<SidebarMenuSubButton isActive={!item.external && isActive(item.href)}>
														{#snippet child({ props })}
															{#if item.external}
																<a
																	href={item.href}
																	target="_blank"
																	rel="noopener noreferrer"
																	{...props}
																>
																	<span>{item.title}</span>
																	<ExternalLink
																		class="ml-auto h-3 w-3 text-muted-foreground"
																		aria-hidden="true"
																	/>
																	<span class="sr-only">(opens in new tab)</span>
																</a>
															{:else}
																<a href={item.href} {...props}>
																	<span>{item.title}</span>
																</a>
															{/if}
														{/snippet}
													</SidebarMenuSubButton>
												</SidebarMenuSubItem>
											{/each}
										</SidebarMenuSub>
									</Collapsible.CollapsibleContent>
								</SidebarMenuItem>
							</Collapsible.Collapsible>
						</SidebarMenu>
					{:else}
						<!-- Non-collapsible group (single item or explicitly not collapsible) -->
						<SidebarGroupLabel>{group.label}</SidebarGroupLabel>
						<SidebarGroupContent>
							<SidebarMenu>
								{#each group.items as item (item.href)}
									<SidebarMenuItem>
										<SidebarMenuButton
											isActive={!item.external && isActive(item.href)}
											tooltipContent={item.title}
										>
											{#snippet child({ props })}
												{#if item.external}
													<a href={item.href} target="_blank" rel="noopener noreferrer" {...props}>
														<item.icon />
														<span>{item.title}</span>
														<ExternalLink
															class="ml-auto h-3 w-3 text-muted-foreground"
															aria-hidden="true"
														/>
														<span class="sr-only">(opens in new tab)</span>
													</a>
												{:else}
													<a href={item.href} {...props}>
														<item.icon />
														<span>{item.title}</span>
													</a>
												{/if}
											{/snippet}
										</SidebarMenuButton>
									</SidebarMenuItem>
								{/each}
							</SidebarMenu>
						</SidebarGroupContent>
					{/if}
				</SidebarGroup>
			{/each}
		</SidebarContent>

		<!-- Sidebar Footer -->
		<SidebarFooter>
			{#if brandingState?.footer_text}
				<div class="px-3 pb-1">
					<p class="truncate text-xs text-muted-foreground">{brandingState.footer_text}</p>
				</div>
			{/if}
			{#if IS_COMMUNITY}
				<!-- AGPLv3 §13: offer the source to everyone using the panel. -->
				<div class="px-3 pb-1">
					<a
						href={SOURCE_URL}
						target="_blank"
						rel="noopener noreferrer"
						class="text-xs text-muted-foreground underline-offset-2 hover:underline"
					>
						Source code (AGPLv3)
					</a>
				</div>
			{/if}
			<SidebarMenu>
				<SidebarMenuItem>
					<DropdownMenu.Root>
						<DropdownMenu.Trigger>
							{#snippet child({ props })}
								<SidebarMenuButton
									size="lg"
									class="data-[state=open]:bg-sidebar-accent data-[state=open]:text-sidebar-accent-foreground"
								>
									{#snippet child({ props: buttonProps })}
										<button {...buttonProps} {...props}>
											<Avatar.Root class="h-8 w-8 rounded-lg">
												<Avatar.Fallback class="rounded-lg">
													{getUserInitials(currentUser)}
												</Avatar.Fallback>
											</Avatar.Root>
											<div class="grid flex-1 text-left text-sm leading-tight">
												<span class="truncate font-semibold">
													{currentUser?.username ?? 'User'}
												</span>
												<span class="truncate text-xs text-muted-foreground">
													{currentUser?.email ?? ''}
												</span>
											</div>
											<ChevronUp class="ml-auto size-4" />
										</button>
									{/snippet}
								</SidebarMenuButton>
							{/snippet}
						</DropdownMenu.Trigger>
						<DropdownMenu.Content
							class="w-[--bits-dropdown-menu-anchor-width] min-w-56 rounded-lg"
							side="top"
							align="end"
							sideOffset={4}
						>
							<DropdownMenu.Item onclick={() => goto('/account')}>
								<UserCog class="mr-2 h-4 w-4" />
								<span>Account &amp; security</span>
							</DropdownMenu.Item>
							<DropdownMenu.Item onclick={handleLogout}>
								<LogOut class="mr-2 h-4 w-4" />
								<span>Log out</span>
							</DropdownMenu.Item>
						</DropdownMenu.Content>
					</DropdownMenu.Root>
				</SidebarMenuItem>
			</SidebarMenu>
		</SidebarFooter>

		<SidebarRail />
	</Sidebar>

	<!-- Main Content -->
	<SidebarInset class="min-w-0">
		<!-- Top Bar -->
		<header
			class="flex h-14 shrink-0 items-center gap-2 border-b border-border/50 bg-background px-4"
		>
			<SidebarTrigger class="-ml-1" />
			<Separator orientation="vertical" class="mr-2 !h-4" />
			<span class="text-sm font-medium text-foreground">{brandingState?.panel_name ?? 'Amira Solo'}</span>

			<div class="ml-auto flex items-center gap-2">
				{#if currentUser?.role === 'admin'}<VersionBadge />{/if}
				<ThemeToggle />
				<a href="/monitoring">
					<Button variant="ghost" size="icon" class="relative h-8 w-8">
						<Bell class="h-4 w-4" />
						{#if alertCount > 0}
							<span
								class="absolute -right-0.5 -top-0.5 flex h-4 min-w-4 items-center justify-center rounded-full bg-red-500 px-1 text-[10px] font-bold text-white"
							>
								{alertCount > 99 ? '99+' : alertCount}
							</span>
						{/if}
						<span class="sr-only">Notifications</span>
					</Button>
				</a>
			</div>
		</header>

		<!-- Page Content -->
		<div class="min-w-0 flex-1 p-4 md:p-6">
			{#if webServer?.switching}
				<div
					class="mb-4 rounded-md border border-blue-300 bg-blue-50 px-3 py-2 text-sm text-blue-900 dark:border-blue-700 dark:bg-blue-950 dark:text-blue-200"
					role="status"
					data-testid="web-server-switch-running"
				>
					The web server is being switched. Changes are refused until it is done (usually one to a few minutes);
					this notice goes away by itself.
					{#if currentUser?.role === 'admin'}
						<a href="/admin/server/web-server" class="underline">Follow the switch</a>
					{/if}
				</div>
			{/if}
			{#if webServer?.staging}
				<div
					class="mb-4 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-950 dark:text-amber-200"
					role="status"
				>
					Web server: MiraServe, our own memory-safe web server. A few features are not
					available with it yet;
					{#if currentUser?.role === 'admin'}
						<a href="/admin/server/web-server" class="underline">Nginx remains available</a>.
					{:else}
						Nginx remains available.
					{/if}
					{#if webServer.rejected_sites.length > 0}
						<span class="mt-1 block font-medium">
							MiraServe refused {webServer.rejected_sites.length} site(s); they are not served:
							{webServer.rejected_sites.join(' · ')}
						</span>
					{/if}
					{#if webServer.site_warnings.length > 0}
						<span class="mt-1 block">
							{webServer.site_warnings.join(' · ')}
						</span>
					{/if}
					{#if webServer.probe_failed && currentUser?.role === 'admin'}
						<span class="mt-1 block font-medium">
							The panel could not ask MiraServe what it supports (is the temporary folder full?).
							No web server change is written until it answers (asked every minute).
						</span>
					{/if}
				</div>
			{/if}
			<LicenseGate
				bind:features={fullFeatures}
				bind:checked={featuresChecked}
				bypass={!!variantFeature}
				isAdmin={currentUser?.role === 'admin'}
				titleFor={lockedTitle}
			>
				{#if variantFeature}
					<VariantUnavailable feature={variantFeature} />
				{:else}
					{@render children()}
				{/if}
			</LicenseGate>
		</div>
	</SidebarInset>
	<Toaster />
	<AiAssistant features={fullFeatures} checked={featuresChecked} />
</SidebarProvider>
