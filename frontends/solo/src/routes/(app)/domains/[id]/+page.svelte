<script lang="ts">
	import { untrack } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { toast } from 'svelte-sonner';
	import {
		ArrowLeft,
		Lock,
		ShieldOff,
		Save,
		Info,
		Settings,
		ShieldCheck,
		Network,
		Upload,
		RefreshCw,
		Trash2,
		Plus,
		Pencil,
		Loader2,
		CheckCircle2,
		CalendarClock,
		Zap,
		HardDrive,
		BarChart3,
		AlertTriangle,
		ExternalLink,
		Code2,
		RotateCcw,
		Scale,
		Heart,
		Cloud,
		CloudOff
	} from '@lucide/svelte';
	import { domainsApi } from '$lib/api/domains';
	import { sslApi } from '$lib/api/ssl';
	import { dnsApi } from '$lib/api/dns';
	import { cloudflareApi, type CfProtectionStatus } from '$lib/api/cloudflare';
	import {
		cacheDomainApi,
		type DomainCacheInfo,
		type UpdateCacheSettingsRequest
	} from '$lib/api/cache';
	import SiteAnalytics from '$lib/components/analytics/site-analytics.svelte';
	import { phpApi, loadPhpVersionOptions, FALLBACK_PHP_VERSIONS } from '$lib/api/php';
	import { loadBalancerApi } from '$lib/api/load-balancer';
	import { api } from '$lib/api/client';
	// Solo Full (the Community export's counterpart renders nothing).
	import ConvertHtaccess from '$lib/components/htaccess/convert-htaccess.svelte';
	import LocalProxyCard from '$lib/components/domains/local-proxy-card.svelte';
	import type {
		Domain,
		UpdateDomainRequest,
		SslStatus,
		UploadCertRequest,
		DnsRecord,
		CreateDnsRecordRequest,
		UpdateDnsRecordRequest,
		DomainPhpSettings,
		UpdatePhpSettingsRequest,
		PhpExtensionsResponse,
		LoadBalancerWithBackends,
		LbBackend,
		DomainCfConfig
	} from '$lib/types';
	import { relativeTime, formatBytes } from '$lib/utils/format';
	import StatusBadge from '$lib/components/common/status-badge.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Separator } from '$lib/components/ui/separator';
	import { Textarea } from '$lib/components/ui/textarea';
	import { Switch } from '$lib/components/ui/switch';
	import * as Card from '$lib/components/ui/card';
	import * as Tabs from '$lib/components/ui/tabs';
	import * as Select from '$lib/components/ui/select';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Table from '$lib/components/ui/table';

	// ── State ──────────────────────────────────────────────────────────
	let domain: Domain | null = $state(null);
	let loading = $state(true);
	// The HTTPS redirect switch: only where it can be changed (MiraServe
	// 0.1.3 or later); on Nginx a site with a certificate always redirects.
	// From the domain answer itself: the web-server route is admin-only.
	let plainHttp = $derived((domain as Domain | null)?.plain_http_supported === true);
	let forceHttpsSaving = $state(false);
	let error = $state('');

	// Settings form
	let settingsPhpVersion = $state('8.3');
	// Installed PHP versions (admin endpoint); the fallback only fills the
	// picker until the real list arrives — the backend rejects uninstalled ones.
	let phpVersionOptions = $state<string[]>([...FALLBACK_PHP_VERSIONS]);
	/** Keep the domain's currently-assigned version selectable even if it was uninstalled. */
	let phpVersionChoices = $derived(
		!settingsPhpVersion || phpVersionOptions.includes(settingsPhpVersion)
			? phpVersionOptions
			: [...phpVersionOptions, settingsPhpVersion]
	);
	let settingsDocRoot = $state('');
	let saving = $state(false);

	// Active tab — read initial value from ?tab= query param if present
	let initialTab = page.url.searchParams.get('tab');
	let activeTab = $state(
		initialTab && ['settings', 'ssl', 'dns', 'cache', 'php', 'analytics', 'load-balancer', 'info'].includes(initialTab)
			? initialTab
			: 'settings'
	);

	// SSL state
	let sslStatus: SslStatus | null = $state(null);
	let sslLoading = $state(false);
	let sslActionLoading = $state(false);
	let sslLoaded = $state(false);
	let uploadDialogOpen = $state(false);
	let uploadCert = $state('');
	let uploadKey = $state('');
	let uploadCaBundle = $state('');
	let removeSslOpen = $state(false);
	let requestAutoRenew = $state(true);

	// DNS state
	let dnsRecords = $state<DnsRecord[]>([]);
	let dnsLoading = $state(false);
	let dnsLoaded = $state(false);
	let dnsDialogOpen = $state(false);
	let dnsDialogMode = $state<'create' | 'edit'>('create');
	let dnsActionLoading = $state(false);
	let dnsEditRecord = $state<DnsRecord | null>(null);
	let dnsDeleteOpen = $state(false);
	let dnsDeleteTarget = $state<DnsRecord | null>(null);

	// DNS form
	let dnsFormType = $state('A');
	let dnsFormName = $state('');
	let dnsFormContent = $state('');
	let dnsFormTtl = $state('3600');
	let dnsFormPriority = $state('10');

	// Cloudflare state
	let cfConfig = $state<DomainCfConfig | null>(null);
	let cfLoading = $state(false);
	let cfSetupToken = $state('');
	let cfSetupLoading = $state(false);
	let cfSyncLoading = $state(false);
	let cfRemoveOpen = $state(false);

	// Cloudflare protection (proxy + origin lockdown, from live Cloudflare records)
	let cfProtection = $state<CfProtectionStatus | null>(null);
	let cfProtectionLoading = $state(false);
	let cfProtectionBusy = $state(false);
	let cfProxyOffOpen = $state(false);

	// Cache state
	let cacheInfo = $state<DomainCacheInfo | null>(null);
	let cacheLoading = $state(false);
	let cacheLoaded = $state(false);
	let cacheSaving = $state(false);
	let cachePurging = $state(false);
	let cachePurgeOpen = $state(false);

	// PHP state
	let phpSettings = $state<DomainPhpSettings | null>(null);
	let phpExtensions = $state<PhpExtensionsResponse | null>(null);
	let phpLoading = $state(false);
	let phpLoaded = $state(false);
	let phpSaving = $state(false);
	let phpResetting = $state(false);
	let phpExtLoading = $state(false);

	// Load Balancer state
	let lbData = $state<LoadBalancerWithBackends[]>([]);
	let lbLoading = $state(false);
	let lbLoaded = $state(false);
	let lbActionLoading = $state(false);
	let lbCreateOpen = $state(false);
	let lbEditOpen = $state(false);
	let lbDeleteOpen = $state(false);
	let lbEditTarget = $state<LoadBalancerWithBackends | null>(null);
	let lbDeleteTarget = $state<LoadBalancerWithBackends | null>(null);
	let lbBackendDialogOpen = $state(false);
	let lbBackendEditOpen = $state(false);
	let lbBackendDeleteOpen = $state(false);
	let lbBackendParent = $state<LoadBalancerWithBackends | null>(null);
	let lbBackendEditTarget = $state<LbBackend | null>(null);
	let lbBackendDeleteTarget = $state<LbBackend | null>(null);
	let lbHealthLoading = $state<string | null>(null);

	// LB create form
	let lbFormName = $state('');
	let lbFormStrategy = $state('roundrobin');
	let lbFormContextPath = $state('/');
	let lbFormHealthEnabled = $state(false);
	let lbFormHealthUrl = $state('/health');
	let lbFormHealthInterval = $state('30');
	let lbFormHealthTimeout = $state('5');
	let lbFormHealthRetries = $state('3');
	let lbFormSticky = $state(false);

	// LB backend form
	let lbBackendFormAddress = $state('');
	let lbBackendFormWeight = $state('1');
	let lbBackendFormMaxConns = $state('100');
	let lbBackendFormInitTimeout = $state('60');
	let lbBackendFormRetryTimeout = $state('0');
	let lbBackendFormLabel = $state('');
	let lbBackendFormEnabled = $state(true);

	// PHP form
	let phpMemoryLimit = $state('256M');
	let phpMaxExecutionTime = $state('300');
	let phpMaxInputTime = $state('120');
	let phpPostMaxSize = $state('64M');
	let phpUploadMaxFilesize = $state('64M');
	let phpMaxFileUploads = $state('20');
	let phpMaxInputVars = $state('1000');
	let phpDisplayErrors = $state(false);
	let phpErrorReporting = $state('E_ALL & ~E_DEPRECATED & ~E_STRICT');
	let phpDateTimezone = $state('UTC');
	let phpSessionGcMaxlifetime = $state('1440');

	// Cache form
	let cacheEnabled = $state(false);
	let cachePrivateEnabled = $state(false);
	let cacheExpire = $state('3600');
	let cachePrivateExpire = $state('3600');
	let cacheMaxObjSize = $state('10');
	let cacheNoCacheUrls = $state('');

	// ── Derived ────────────────────────────────────────────────────────
	let domainId = $derived(page.params.id ?? '');

	let hasSettingsChanged = $derived.by(() => {
		if (!domain) return false;
		return (
			settingsPhpVersion !== (domain.php_version ?? '8.3') ||
			settingsDocRoot !== (domain.document_root ?? '')
		);
	});

	let showPriority = $derived(dnsFormType === 'MX' || dnsFormType === 'SRV');

	let sslDaysClass = $derived.by(() => {
		if (!sslStatus?.days_until_expiry) return 'text-muted-foreground';
		if (sslStatus.days_until_expiry < 7) return 'text-red-500';
		if (sslStatus.days_until_expiry < 30) return 'text-yellow-500';
		return 'text-emerald-500';
	});

	// ── Data loading ───────────────────────────────────────────────────
	async function loadPhpVersions() {
		const { versions } = await loadPhpVersionOptions();
		phpVersionOptions = versions;
	}

	let repairing = $state(false);
	async function repairSite() {
		repairing = true;
		try {
			domain = await domainsApi.repair(domainId);
			if (domain.site_offline) {
				toast.error('The site is still offline: its configuration is still refused');
			} else {
				toast.success('Site configuration rewritten and back online');
			}
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Repair failed');
		} finally {
			repairing = false;
		}
	}

	async function loadDomain() {
		loading = true;
		error = '';
		try {
			domain = await domainsApi.get(domainId);
			settingsPhpVersion = domain.php_version ?? '8.3';
			settingsDocRoot = domain.document_root ?? '';
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to load domain';
			toast.error(error);
		} finally {
			loading = false;
		}
	}

	$effect(() => {
		// Track only domainId; prevent loadDomain's internal state from re-triggering
		const _id = domainId;
		untrack(() => {
			sslLoaded = false;
			dnsLoaded = false;
			cacheLoaded = false;
			phpLoaded = false;
			lbLoaded = false;
			loadDomain();
			loadPhpVersions();
		});
	});

	// Load SSL data when tab activated
	$effect(() => {
		if (activeTab === 'ssl' && !sslLoaded && domainId) {
			untrack(() => loadSslStatus());
		}
	});

	// Load DNS data when tab activated
	$effect(() => {
		if (activeTab === 'dns' && !dnsLoaded && domainId) {
			untrack(() => {
				loadDnsRecords();
				loadCfConfig();
			});
		}
	});

	// Load Cache data when tab activated
	$effect(() => {
		if (activeTab === 'cache' && !cacheLoaded && domainId) {
			untrack(() => loadCacheInfo());
		}
	});

	// Load PHP data when tab activated
	$effect(() => {
		if (activeTab === 'php' && !phpLoaded && domainId) {
			untrack(() => {
				loadPhpSettings();
				loadPhpExtensions();
			});
		}
	});

	// Load LB data when tab activated
	$effect(() => {
		if (activeTab === 'load-balancer' && !lbLoaded && domainId) {
			untrack(() => loadLbData());
		}
	});

	async function loadLbData() {
		lbLoading = true;
		try {
			lbData = await loadBalancerApi.list(domainId);
			lbLoaded = true;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load load balancers');
		} finally {
			lbLoading = false;
		}
	}

	function openCreateLb() {
		lbFormName = '';
		lbFormStrategy = 'roundrobin';
		lbFormContextPath = '/';
		lbFormHealthEnabled = false;
		lbFormHealthUrl = '/health';
		lbFormHealthInterval = '30';
		lbFormHealthTimeout = '5';
		lbFormHealthRetries = '3';
		lbFormSticky = false;
		lbCreateOpen = true;
	}

	function openEditLb(lb: LoadBalancerWithBackends) {
		lbEditTarget = lb;
		lbFormName = lb.name;
		lbFormStrategy = lb.strategy;
		lbFormContextPath = '/';
		lbFormHealthEnabled = lb.health_check_enabled;
		lbFormHealthUrl = lb.health_check_url ?? '/health';
		lbFormHealthInterval = String(lb.health_check_interval ?? 30);
		lbFormHealthTimeout = String(lb.health_check_timeout ?? 5);
		lbFormHealthRetries = String(lb.health_check_retries ?? 3);
		lbFormSticky = lb.sticky_sessions;
		lbEditOpen = true;
	}

	async function handleCreateLb() {
		lbActionLoading = true;
		try {
			await loadBalancerApi.create(domainId, {
				name: lbFormName,
				strategy: lbFormStrategy,
				context_path: lbFormContextPath,
				health_check_enabled: lbFormHealthEnabled,
				health_check_url: lbFormHealthEnabled ? lbFormHealthUrl : undefined,
				health_check_interval: lbFormHealthEnabled ? parseInt(lbFormHealthInterval) || 30 : undefined,
				health_check_timeout: lbFormHealthEnabled ? parseInt(lbFormHealthTimeout) || 5 : undefined,
				health_check_retries: lbFormHealthEnabled ? parseInt(lbFormHealthRetries) || 3 : undefined,
				sticky_sessions: lbFormSticky
			});
			toast.success('Load balancer created');
			lbCreateOpen = false;
			await loadLbData();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to create load balancer');
		} finally {
			lbActionLoading = false;
		}
	}

	async function handleUpdateLb() {
		if (!lbEditTarget) return;
		lbActionLoading = true;
		try {
			await loadBalancerApi.update(domainId, lbEditTarget.id, {
				name: lbFormName,
				strategy: lbFormStrategy,
				context_path: lbFormContextPath,
				health_check_enabled: lbFormHealthEnabled,
				health_check_url: lbFormHealthEnabled ? lbFormHealthUrl : undefined,
				health_check_interval: lbFormHealthEnabled ? parseInt(lbFormHealthInterval) || 30 : undefined,
				health_check_timeout: lbFormHealthEnabled ? parseInt(lbFormHealthTimeout) || 5 : undefined,
				health_check_retries: lbFormHealthEnabled ? parseInt(lbFormHealthRetries) || 3 : undefined,
				sticky_sessions: lbFormSticky
			});
			toast.success('Load balancer updated');
			lbEditOpen = false;
			await loadLbData();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update load balancer');
		} finally {
			lbActionLoading = false;
		}
	}

	async function handleDeleteLb() {
		if (!lbDeleteTarget) return;
		lbActionLoading = true;
		try {
			await loadBalancerApi.delete(domainId, lbDeleteTarget.id);
			toast.success('Load balancer deleted');
			lbDeleteOpen = false;
			await loadLbData();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete load balancer');
		} finally {
			lbActionLoading = false;
		}
	}

	async function handleToggleLb(lb: LoadBalancerWithBackends) {
		try {
			await loadBalancerApi.update(domainId, lb.id, { enabled: !lb.enabled });
			toast.success(lb.enabled ? 'Load balancer disabled' : 'Load balancer enabled');
			await loadLbData();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to toggle load balancer');
		}
	}

	function openAddBackend(lb: LoadBalancerWithBackends) {
		lbBackendParent = lb;
		lbBackendFormAddress = '';
		lbBackendFormWeight = '1';
		lbBackendFormMaxConns = '100';
		lbBackendFormInitTimeout = '60';
		lbBackendFormRetryTimeout = '0';
		lbBackendFormLabel = '';
		lbBackendFormEnabled = true;
		lbBackendDialogOpen = true;
	}

	function openEditBackend(lb: LoadBalancerWithBackends, backend: LbBackend) {
		lbBackendParent = lb;
		lbBackendEditTarget = backend;
		lbBackendFormAddress = backend.address;
		lbBackendFormWeight = String(backend.weight);
		lbBackendFormMaxConns = String(backend.max_connections);
		lbBackendFormInitTimeout = String(backend.init_timeout);
		lbBackendFormRetryTimeout = String(backend.retry_timeout);
		lbBackendFormLabel = backend.label ?? '';
		lbBackendFormEnabled = backend.enabled;
		lbBackendEditOpen = true;
	}

	async function handleAddBackend() {
		if (!lbBackendParent) return;
		lbActionLoading = true;
		try {
			await loadBalancerApi.addBackend(domainId, lbBackendParent.id, {
				address: lbBackendFormAddress,
				weight: parseInt(lbBackendFormWeight) || 1,
				max_connections: parseInt(lbBackendFormMaxConns) || 100,
				init_timeout: parseInt(lbBackendFormInitTimeout) || 60,
				retry_timeout: parseInt(lbBackendFormRetryTimeout) || 0,
				label: lbBackendFormLabel || undefined
			});
			toast.success('Backend added');
			lbBackendDialogOpen = false;
			await loadLbData();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to add backend');
		} finally {
			lbActionLoading = false;
		}
	}

	async function handleUpdateBackend() {
		if (!lbBackendParent || !lbBackendEditTarget) return;
		lbActionLoading = true;
		try {
			await loadBalancerApi.updateBackend(
				domainId,
				lbBackendParent.id,
				lbBackendEditTarget.id,
				{
					address: lbBackendFormAddress,
					weight: parseInt(lbBackendFormWeight) || 1,
					max_connections: parseInt(lbBackendFormMaxConns) || 100,
					init_timeout: parseInt(lbBackendFormInitTimeout) || 60,
					retry_timeout: parseInt(lbBackendFormRetryTimeout) || 0,
					enabled: lbBackendFormEnabled,
					label: lbBackendFormLabel || undefined
				}
			);
			toast.success('Backend updated');
			lbBackendEditOpen = false;
			await loadLbData();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update backend');
		} finally {
			lbActionLoading = false;
		}
	}

	async function handleRemoveBackend() {
		if (!lbBackendParent || !lbBackendDeleteTarget) return;
		lbActionLoading = true;
		try {
			await loadBalancerApi.removeBackend(domainId, lbBackendParent.id, lbBackendDeleteTarget.id);
			toast.success('Backend removed');
			lbBackendDeleteOpen = false;
			await loadLbData();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to remove backend');
		} finally {
			lbActionLoading = false;
		}
	}

	async function handleCheckHealth(lb: LoadBalancerWithBackends) {
		lbHealthLoading = lb.id;
		try {
			await loadBalancerApi.checkHealth(domainId, lb.id);
			toast.success('Health check complete');
			await loadLbData();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Health check failed');
		} finally {
			lbHealthLoading = null;
		}
	}

	function healthDot(status: string): string {
		switch (status) {
			case 'healthy':
				return 'bg-emerald-500';
			case 'unhealthy':
				return 'bg-red-500';
			default:
				return 'bg-gray-400';
		}
	}

	function strategyLabel(s: string): string {
		switch (s) {
			case 'roundrobin':
				return 'Round Robin';
			case 'leastconn':
				return 'Least Connections';
			case 'iphash':
				return 'IP Hash';
			default:
				return s;
		}
	}

	async function loadSslStatus() {
		sslLoading = true;
		try {
			sslStatus = await sslApi.getStatus(domainId);
			sslLoaded = true;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load SSL status');
		} finally {
			sslLoading = false;
		}
	}

	async function loadDnsRecords() {
		dnsLoading = true;
		try {
			dnsRecords = await dnsApi.list(domainId);
			dnsLoaded = true;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load DNS records');
		} finally {
			dnsLoading = false;
		}
	}

	async function loadCfConfig() {
		cfLoading = true;
		try {
			cfConfig = await cloudflareApi.getConfig(domainId);
		} catch (err) {
			// CF not configured is expected for most domains
		} finally {
			cfLoading = false;
		}
		if (cfConfig) await loadCfProtection();
	}

	async function loadCfProtection() {
		cfProtectionLoading = true;
		try {
			cfProtection = await cloudflareApi.getProtection(domainId);
		} catch (err) {
			cfProtection = null;
			toast.error(err instanceof Error ? err.message : 'Could not read the Cloudflare protection status');
		} finally {
			cfProtectionLoading = false;
		}
	}

	async function setCfProxy(enabled: boolean) {
		cfProtectionBusy = true;
		try {
			const out = await cloudflareApi.setProxy(domainId, enabled);
			cfProtection = out.status;
			if (out.failed.length > 0) {
				toast.warning('Some records were not changed', { description: out.failed.join('\n') });
			} else {
				toast.success(enabled ? 'Visitors now go through Cloudflare' : 'Visitors now reach this server directly');
			}
			if (out.lockdown_removed) toast.info('Lockdown was switched off');
			// The DNS table shows the proxy status of the panel's records.
			loadDnsRecords();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to change the Cloudflare proxy');
			await loadCfProtection();
		} finally {
			cfProtectionBusy = false;
		}
	}

	function handleCfProxyChange(enabled: boolean) {
		if (enabled) {
			setCfProxy(true);
		} else {
			cfProxyOffOpen = true;
		}
	}

	async function handleCfLockdownChange(enabled: boolean) {
		cfProtectionBusy = true;
		try {
			cfProtection = await cloudflareApi.setLockdown(domainId, enabled);
			toast.success(
				enabled ? 'Only visitors that come through Cloudflare are accepted now' : 'Lockdown switched off'
			);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to change the lockdown');
			await loadCfProtection();
		} finally {
			cfProtectionBusy = false;
		}
	}

	async function handleCfSetup() {
		if (!cfSetupToken.trim()) {
			toast.error('Cloudflare API token is required');
			return;
		}
		cfSetupLoading = true;
		try {
			cfConfig = await cloudflareApi.setup(domainId, { cf_api_token: cfSetupToken.trim() });
			cfSetupToken = '';
			toast.success('Cloudflare connected successfully');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to connect Cloudflare');
		} finally {
			cfSetupLoading = false;
		}
	}

	async function handleCfSync() {
		cfSyncLoading = true;
		try {
			cfConfig = await cloudflareApi.sync(domainId);
			toast.success('DNS records synced to Cloudflare');
			loadDnsRecords();
			loadCfProtection();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to sync to Cloudflare');
		} finally {
			cfSyncLoading = false;
		}
	}

	async function handleCfToggle(field: 'enabled' | 'proxy_default', value: boolean) {
		try {
			cfConfig = await cloudflareApi.update(domainId, { [field]: value });
			if (field === 'enabled') loadCfProtection();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update Cloudflare settings');
		}
	}

	async function handleCfRemove() {
		try {
			await cloudflareApi.remove(domainId);
			cfConfig = null;
			cfProtection = null;
			cfRemoveOpen = false;
			toast.success('Cloudflare integration removed');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to remove Cloudflare');
		}
	}

	async function toggleCfProxied(record: DnsRecord) {
		try {
			const updated = await dnsApi.update(domainId, record.id, { cf_proxied: !record.cf_proxied });
			dnsRecords = dnsRecords.map((r) => (r.id === updated.id ? updated : r));
			if (cfProtection) loadCfProtection();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to toggle proxy');
		}
	}

	// ── Update domain ──────────────────────────────────────────────────
	async function handleSaveSettings() {
		if (!domain) return;

		saving = true;
		try {
			const request: UpdateDomainRequest = {
				php_version: settingsPhpVersion,
				document_root: settingsDocRoot || undefined
			};
			domain = await domainsApi.update(domain.id, request);
			settingsPhpVersion = domain.php_version ?? '8.3';
			settingsDocRoot = domain.document_root ?? '';
			toast.success('Domain settings updated successfully');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update domain');
		} finally {
			saving = false;
		}
	}

	// ── SSL Actions ────────────────────────────────────────────────────
	async function handleRequestCert() {
		sslActionLoading = true;
		try {
			sslStatus = await sslApi.request(domainId, { auto_renew: requestAutoRenew });
			toast.success('SSL certificate requested successfully');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to request SSL certificate');
		} finally {
			sslActionLoading = false;
		}
	}

	async function handleUploadCert() {
		if (!uploadCert.trim() || !uploadKey.trim()) {
			toast.error('Certificate and private key are required');
			return;
		}

		sslActionLoading = true;
		try {
			const data: UploadCertRequest = {
				certificate: uploadCert.trim(),
				private_key: uploadKey.trim(),
				ca_bundle: uploadCaBundle.trim() || undefined
			};
			sslStatus = await sslApi.upload(domainId, data);
			uploadDialogOpen = false;
			uploadCert = '';
			uploadKey = '';
			uploadCaBundle = '';
			toast.success('SSL certificate uploaded successfully');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to upload SSL certificate');
		} finally {
			sslActionLoading = false;
		}
	}

	async function handleRenewCert() {
		sslActionLoading = true;
		try {
			sslStatus = await sslApi.renew(domainId);
			toast.success('SSL certificate renewed successfully');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to renew SSL certificate');
		} finally {
			sslActionLoading = false;
		}
	}

	async function handleForceHttps(on: boolean) {
		if (!domain) return;
		forceHttpsSaving = true;
		try {
			domain = await domainsApi.update(domainId, { force_https: on });
			toast.success(on ? 'HTTP is redirected to HTTPS' : 'The site also answers over plain HTTP');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to change the HTTPS redirect');
			// Show what the server has, not what was clicked.
			try {
				domain = await domainsApi.get(domainId);
			} catch {
				/* the page keeps the last answer */
			}
		} finally {
			forceHttpsSaving = false;
		}
	}

	async function handleRemoveSsl() {
		sslActionLoading = true;
		try {
			await sslApi.remove(domainId);
			sslStatus = {
				ssl_enabled: false,
				issuer: null,
				subject: null,
				valid_from: null,
				valid_until: null,
				auto_renew: false,
				days_until_expiry: null
			};
			removeSslOpen = false;
			toast.success('SSL certificate removed');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to remove SSL certificate');
		} finally {
			sslActionLoading = false;
		}
	}

	// ── DNS Actions ────────────────────────────────────────────────────
	function openDnsCreateDialog() {
		dnsDialogMode = 'create';
		dnsEditRecord = null;
		dnsFormType = 'A';
		dnsFormName = '';
		dnsFormContent = '';
		dnsFormTtl = '3600';
		dnsFormPriority = '10';
		dnsDialogOpen = true;
	}

	function openDnsEditDialog(record: DnsRecord) {
		dnsDialogMode = 'edit';
		dnsEditRecord = record;
		dnsFormType = record.record_type;
		dnsFormName = record.name;
		dnsFormContent = record.content;
		dnsFormTtl = String(record.ttl ?? 3600);
		dnsFormPriority = String(record.priority ?? 10);
		dnsDialogOpen = true;
	}

	async function handleDnsSave() {
		if (!dnsFormName.trim() || !dnsFormContent.trim()) {
			toast.error('Name and content are required');
			return;
		}

		dnsActionLoading = true;
		try {
			if (dnsDialogMode === 'create') {
				const data: CreateDnsRecordRequest = {
					record_type: dnsFormType,
					name: dnsFormName.trim(),
					content: dnsFormContent.trim(),
					ttl: parseInt(dnsFormTtl) || 3600,
					priority: showPriority ? parseInt(dnsFormPriority) || undefined : undefined
				};
				const record = await dnsApi.create(domainId, data);
				dnsRecords = [...dnsRecords, record];
				toast.success('DNS record created');
			} else if (dnsEditRecord) {
				const data: UpdateDnsRecordRequest = {
					content: dnsFormContent.trim(),
					ttl: parseInt(dnsFormTtl) || 3600,
					priority: showPriority ? parseInt(dnsFormPriority) || undefined : undefined
				};
				const updated = await dnsApi.update(domainId, dnsEditRecord.id, data);
				dnsRecords = dnsRecords.map((r) => (r.id === updated.id ? updated : r));
				toast.success('DNS record updated');
			}
			dnsDialogOpen = false;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to save DNS record');
		} finally {
			dnsActionLoading = false;
		}
	}

	function confirmDeleteDns(record: DnsRecord) {
		dnsDeleteTarget = record;
		dnsDeleteOpen = true;
	}

	async function handleDeleteDns() {
		if (!dnsDeleteTarget) return;
		try {
			await dnsApi.delete(domainId, dnsDeleteTarget.id);
			dnsRecords = dnsRecords.filter((r) => r.id !== dnsDeleteTarget!.id);
			toast.success('DNS record deleted');
			dnsDeleteTarget = null;
			dnsDeleteOpen = false;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete DNS record');
		}
	}

	// ── Analytics Actions ───────────────────────────────────────────────
	let analyticsReportLoading = $state(false);

	async function openDetailedReport() {
		analyticsReportLoading = true;
		try {
			const resp = await api.fetchAuthenticated('GET', `/domains/${domainId}/analytics/report`);
			if (!resp.ok) {
				const err = await resp.json().catch(() => ({ error: 'Failed to load report' }));
				throw new Error(err.error);
			}
			const html = await resp.text();
			const blob = new Blob([html], { type: 'text/html' });
			const url = URL.createObjectURL(blob);
			window.open(url, '_blank');
			// Clean up blob URL after a delay
			setTimeout(() => URL.revokeObjectURL(url), 60000);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to generate report');
		} finally {
			analyticsReportLoading = false;
		}
	}

	// ── Cache Actions ──────────────────────────────────────────────────
	async function loadCacheInfo() {
		cacheLoading = true;
		try {
			cacheInfo = await cacheDomainApi.get(domainId);
			cacheLoaded = true;
			// Populate form from settings
			cacheEnabled = cacheInfo.settings.cache_enabled;
			cachePrivateEnabled = cacheInfo.settings.private_cache_enabled;
			cacheExpire = String(cacheInfo.settings.expire_in_seconds);
			cachePrivateExpire = String(cacheInfo.settings.private_expire_seconds);
			cacheMaxObjSize = String(Math.round(cacheInfo.settings.max_cache_obj_size / 1000000));
			cacheNoCacheUrls = cacheInfo.settings.no_cache_urls.join('\n');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load cache settings');
		} finally {
			cacheLoading = false;
		}
	}

	async function handleSaveCacheSettings() {
		cacheSaving = true;
		try {
			const data: UpdateCacheSettingsRequest = {
				cache_enabled: cacheEnabled,
				private_cache_enabled: cachePrivateEnabled,
				expire_in_seconds: parseInt(cacheExpire) || 3600,
				private_expire_seconds: parseInt(cachePrivateExpire) || 3600,
				max_cache_obj_size: (parseInt(cacheMaxObjSize) || 10) * 1000000,
				no_cache_urls: cacheNoCacheUrls
					.split('\n')
					.map((u) => u.trim())
					.filter(Boolean)
			};
			const settings = await cacheDomainApi.update(domainId, data);
			if (cacheInfo) {
				cacheInfo = { ...cacheInfo, settings };
			}
			toast.success('Cache settings saved and applied');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to save cache settings');
		} finally {
			cacheSaving = false;
		}
	}

	async function handlePurgeCache() {
		cachePurging = true;
		try {
			await cacheDomainApi.purge(domainId);
			toast.success('Domain cache purged successfully');
			// Reload to update size
			await loadCacheInfo();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to purge cache');
		} finally {
			cachePurging = false;
			cachePurgeOpen = false;
		}
	}


	// ── PHP Actions ───────────────────────────────────────────────────
	async function loadPhpSettings() {
		phpLoading = true;
		try {
			phpSettings = await phpApi.getSettings(domainId);
			phpLoaded = true;
			populatePhpForm(phpSettings);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load PHP settings');
		} finally {
			phpLoading = false;
		}
	}

	async function loadPhpExtensions() {
		phpExtLoading = true;
		try {
			phpExtensions = await phpApi.listExtensions(domainId);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load PHP extensions');
		} finally {
			phpExtLoading = false;
		}
	}

	function populatePhpForm(s: DomainPhpSettings) {
		phpMemoryLimit = s.memory_limit;
		phpMaxExecutionTime = String(s.max_execution_time);
		phpMaxInputTime = String(s.max_input_time);
		phpPostMaxSize = s.post_max_size;
		phpUploadMaxFilesize = s.upload_max_filesize;
		phpMaxFileUploads = String(s.max_file_uploads);
		phpMaxInputVars = String(s.max_input_vars);
		phpDisplayErrors = s.display_errors;
		phpErrorReporting = s.error_reporting;
		phpDateTimezone = s.date_timezone;
		phpSessionGcMaxlifetime = String(s.session_gc_maxlifetime);
	}

	async function handleSavePhpSettings() {
		phpSaving = true;
		try {
			const data: UpdatePhpSettingsRequest = {
				memory_limit: phpMemoryLimit,
				max_execution_time: parseInt(phpMaxExecutionTime) || 300,
				max_input_time: parseInt(phpMaxInputTime) || 120,
				post_max_size: phpPostMaxSize,
				upload_max_filesize: phpUploadMaxFilesize,
				max_file_uploads: parseInt(phpMaxFileUploads) || 20,
				max_input_vars: parseInt(phpMaxInputVars) || 1000,
				display_errors: phpDisplayErrors,
				error_reporting: phpErrorReporting,
				date_timezone: phpDateTimezone,
				session_gc_maxlifetime: parseInt(phpSessionGcMaxlifetime) || 1440
			};
			phpSettings = await phpApi.updateSettings(domainId, data);
			populatePhpForm(phpSettings);
			toast.success('PHP settings saved and applied');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to save PHP settings');
		} finally {
			phpSaving = false;
		}
	}

	async function handleResetPhpSettings() {
		phpResetting = true;
		try {
			phpSettings = await phpApi.resetSettings(domainId);
			populatePhpForm(phpSettings);
			toast.success('PHP settings reset to defaults');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to reset PHP settings');
		} finally {
			phpResetting = false;
		}
	}

	// ── Helpers ────────────────────────────────────────────────────────
	function formatDate(dateStr: string): string {
		return new Date(dateStr).toLocaleString();
	}

	function formatShortDate(dateStr: string): string {
		return new Date(dateStr).toLocaleDateString(undefined, {
			year: 'numeric',
			month: 'short',
			day: 'numeric'
		});
	}
</script>

<svelte:head>
	<title>{domain?.domain ?? 'Domain'} - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<!-- Back button -->
	<Button variant="ghost" class="-ml-2" onclick={() => goto('/domains')}>
		<ArrowLeft class="mr-2 h-4 w-4" />
		Back to Domains
	</Button>

	{#if loading}
		<!-- Loading skeleton -->
		<div class="space-y-4">
			<Skeleton class="h-8 w-64" />
			<Skeleton class="h-5 w-48" />
			<div class="mt-6 space-y-3">
				<Skeleton class="h-10 w-full" />
				<Skeleton class="h-40 w-full" />
			</div>
		</div>
	{:else if error && !domain}
		<!-- Error state -->
		<div class="flex flex-col items-center justify-center py-12 text-center">
			<p class="text-sm text-destructive">{error}</p>
			<Button variant="outline" class="mt-4" onclick={loadDomain}>Retry</Button>
		</div>
	{:else if domain}
		<!-- Domain header -->
		<div class="space-y-1">
			<div class="flex items-center gap-3">
				<h1 class="text-2xl font-bold tracking-tight">{domain.domain}</h1>
				<StatusBadge status={domain.domain_type} />
				<StatusBadge status={domain.status ?? 'active'} />
			</div>
			{#if domain.document_root}
				<p class="text-sm text-muted-foreground">{domain.document_root}</p>
			{/if}
		</div>

		<!-- Tabs -->
		{#if domain.site_offline}
			<div class="mb-4 flex flex-col gap-2 rounded-md border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-700 dark:text-red-300 sm:flex-row sm:items-center">
				<AlertTriangle class="h-4 w-4 shrink-0" />
				<div class="flex-1">
					<p class="font-medium">This site is offline: its web server configuration was refused.</p>
					{#if domain.offline_reason}
						<p class="mt-1 break-all font-mono text-xs">{domain.offline_reason}</p>
					{/if}
				</div>
				<Button size="sm" variant="outline" disabled={repairing} onclick={repairSite}>
					{repairing ? 'Repairing…' : 'Repair site'}
				</Button>
			</div>
		{/if}

		<Tabs.Root bind:value={activeTab}>
			<Tabs.List>
				<Tabs.Trigger value="settings">
					<Settings class="mr-2 h-4 w-4" />
					Settings
				</Tabs.Trigger>
				<Tabs.Trigger value="ssl">
					<ShieldCheck class="mr-2 h-4 w-4" />
					SSL
				</Tabs.Trigger>
				<Tabs.Trigger value="dns">
					<Network class="mr-2 h-4 w-4" />
					DNS
				</Tabs.Trigger>
				<Tabs.Trigger value="cache">
					<Zap class="mr-2 h-4 w-4" />
					Cache
				</Tabs.Trigger>
				<Tabs.Trigger value="php">
					<Code2 class="mr-2 h-4 w-4" />
					PHP
				</Tabs.Trigger>
				<Tabs.Trigger value="analytics">
					<BarChart3 class="mr-2 h-4 w-4" />
					Analytics
				</Tabs.Trigger>
				<Tabs.Trigger value="load-balancer">
					<Scale class="mr-2 h-4 w-4" />
					Load Balancer
				</Tabs.Trigger>
				<Tabs.Trigger value="info">
					<Info class="mr-2 h-4 w-4" />
					Info
				</Tabs.Trigger>
			</Tabs.List>

			<!-- Settings Tab -->
			<Tabs.Content value="settings">
				<Card.Root>
					<Card.Header>
						<Card.Title>Domain Settings</Card.Title>
						<Card.Description>
							Configure PHP version and document root for this domain.
						</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-6">
						<!-- PHP Version -->
						<div class="grid gap-2">
							<Label>PHP Version</Label>
							<Select.Root type="single" bind:value={settingsPhpVersion}>
								<Select.Trigger class="w-full max-w-xs" disabled={saving}>
									PHP {settingsPhpVersion}
								</Select.Trigger>
								<Select.Content>
									{#each phpVersionChoices as version (version)}
										<Select.Item value={version} label="PHP {version}">PHP {version}</Select.Item>
									{/each}
								</Select.Content>
							</Select.Root>
						</div>

						<!-- Document Root -->
						<div class="grid gap-2">
							<Label for="document-root">Document Root</Label>
							<Input
								id="document-root"
								placeholder="/home/user/public_html"
								bind:value={settingsDocRoot}
								disabled={saving}
								class="max-w-lg"
							/>
							<p class="text-xs text-muted-foreground">
								The directory where your website files are served from.
							</p>
						</div>
					</Card.Content>
					<Card.Footer>
						<Button
							onclick={handleSaveSettings}
							disabled={saving || !hasSettingsChanged}
						>
							<Save class="mr-2 h-4 w-4" />
							{#if saving}
								Saving...
							{:else}
								Save Changes
							{/if}
						</Button>
					</Card.Footer>
				</Card.Root>
				<div class="mt-6">
					<LocalProxyCard {domainId} />
				</div>
				<ConvertHtaccess domainId={domainId} />
			</Tabs.Content>

			<!-- SSL Tab -->
			<Tabs.Content value="ssl">
				<Card.Root>
					<Card.Header>
						<Card.Title>SSL Certificate</Card.Title>
						<Card.Description>
							Manage SSL/TLS certificates for secure HTTPS connections.
						</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-6">
						{#if sslLoading}
							<div class="space-y-4">
								<Skeleton class="h-20 w-full" />
								<Skeleton class="h-10 w-48" />
							</div>
						{:else if sslStatus}
							<!-- SSL Status Card -->
							<div class="flex items-start gap-4 rounded-lg border p-4">
								{#if sslStatus.ssl_enabled}
									<div class="rounded-full bg-emerald-500/10 p-2">
										<Lock class="h-5 w-5 text-emerald-500" />
									</div>
									<div class="flex-1 space-y-2">
										<div class="flex items-center gap-2">
											<p class="font-medium">SSL Enabled</p>
											<Badge variant="secondary">
												{sslStatus.issuer === 'letsencrypt' ? "Let's Encrypt" : sslStatus.issuer ?? 'Custom'}
											</Badge>
										</div>
										{#if sslStatus.valid_until}
											<div class="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-muted-foreground">
												<span class="flex items-center gap-1">
													<CalendarClock class="h-3.5 w-3.5" />
													Expires: {formatShortDate(sslStatus.valid_until)}
												</span>
												{#if sslStatus.days_until_expiry !== null}
													<span class={sslDaysClass}>
														{sslStatus.days_until_expiry} days remaining
													</span>
												{/if}
											</div>
										{/if}
										<div class="flex items-center gap-2 text-sm">
											<span class="text-muted-foreground">Auto-renew:</span>
											{#if sslStatus.auto_renew}
												<Badge variant="default" class="text-xs">
													<CheckCircle2 class="mr-1 h-3 w-3" />
													Enabled
												</Badge>
											{:else}
												<Badge variant="outline" class="text-xs">Disabled</Badge>
											{/if}
										</div>
									</div>
								{:else}
									<div class="rounded-full bg-muted p-2">
										<ShieldOff class="h-5 w-5 text-muted-foreground" />
									</div>
									<div>
										<p class="font-medium">No SSL configured</p>
										<p class="text-sm text-muted-foreground">
											This domain is not protected with an SSL certificate. Request a free
											Let's Encrypt certificate or upload a custom one.
										</p>
									</div>
								{/if}
							</div>

							{#if plainHttp && domain}
								<div class="flex items-start justify-between gap-4 rounded-lg border p-4">
									<div class="space-y-1">
										<Label for="force-https" class="font-medium">Redirect HTTP to HTTPS</Label>
										<p class="text-sm text-muted-foreground">
											On: visitors of http:// are sent to https:// while the site has a valid
											certificate. Off: the site also answers over plain HTTP. A site without a
											valid certificate always answers over plain HTTP.
										</p>
									</div>
									<Switch
										id="force-https"
										checked={domain.force_https ?? true}
										disabled={forceHttpsSaving}
										onCheckedChange={(v) => handleForceHttps(v)}
									/>
								</div>
							{/if}

							<!-- SSL Actions -->
							<Separator />
							<div class="flex flex-wrap gap-3">
								{#if !sslStatus.ssl_enabled}
									<!-- Request Let's Encrypt -->
									<div class="flex flex-col gap-3">
										<div class="flex items-center gap-2">
											<Switch bind:checked={requestAutoRenew} />
											<Label class="text-sm">Enable auto-renew</Label>
										</div>
										<Button
											onclick={handleRequestCert}
											disabled={sslActionLoading}
										>
											{#if sslActionLoading}
												<Loader2 class="mr-2 h-4 w-4 animate-spin" />
											{:else}
												<ShieldCheck class="mr-2 h-4 w-4" />
											{/if}
											Request Let's Encrypt Certificate
										</Button>
									</div>
								{/if}

								<Button
									variant="outline"
									onclick={() => (uploadDialogOpen = true)}
									disabled={sslActionLoading}
								>
									<Upload class="mr-2 h-4 w-4" />
									Upload Custom Certificate
								</Button>

								{#if sslStatus.ssl_enabled && sslStatus.issuer === 'letsencrypt'}
									<Button
										variant="outline"
										onclick={handleRenewCert}
										disabled={sslActionLoading}
									>
										{#if sslActionLoading}
											<Loader2 class="mr-2 h-4 w-4 animate-spin" />
										{:else}
											<RefreshCw class="mr-2 h-4 w-4" />
										{/if}
										Renew Now
									</Button>
								{/if}

								{#if sslStatus.ssl_enabled}
									<Button
										variant="destructive"
										onclick={() => (removeSslOpen = true)}
										disabled={sslActionLoading}
									>
										<Trash2 class="mr-2 h-4 w-4" />
										Remove SSL
									</Button>
								{/if}
							</div>
						{:else}
							<!-- Not yet loaded / error fallback -->
							<div class="flex items-center gap-3 rounded-lg border p-4">
								<ShieldOff class="h-5 w-5 text-muted-foreground" />
								<div>
									<p class="font-medium">SSL Status Unavailable</p>
									<p class="text-sm text-muted-foreground">
										Unable to load SSL status.
									</p>
								</div>
							</div>
							<Button variant="outline" onclick={loadSslStatus}>Retry</Button>
						{/if}
					</Card.Content>
				</Card.Root>
			</Tabs.Content>

			<!-- DNS Tab -->
			<Tabs.Content value="dns">
				<div class="space-y-6">
					<!-- Cloudflare DNS Sync Section -->
					<Card.Root>
						<Card.Header class="pb-3">
							<div class="flex items-center gap-2">
								<Cloud class="h-5 w-5 text-orange-500" />
								<Card.Title class="text-base">Cloudflare DNS Sync</Card.Title>
							</div>
						</Card.Header>
						<Card.Content>
							{#if cfLoading}
								<Skeleton class="h-16 w-full" />
							{:else if cfConfig}
								<!-- Connected State -->
								<div class="space-y-4">
									<div class="flex items-center justify-between">
										<div class="flex items-center gap-3">
											<div class="flex items-center gap-2">
												<div class="h-2 w-2 rounded-full {cfConfig.sync_status === 'success' ? 'bg-green-500' : cfConfig.sync_status === 'error' ? 'bg-red-500' : cfConfig.sync_status === 'syncing' ? 'bg-yellow-500' : 'bg-gray-400'}"></div>
												<span class="text-sm font-medium">Zone: {cfConfig.cf_zone_name}</span>
											</div>
											{#if cfConfig.last_sync_at}
												<span class="text-xs text-muted-foreground">
													Synced {relativeTime(cfConfig.last_sync_at)}
												</span>
											{/if}
										</div>
										<div class="flex items-center gap-2">
											<Button
												variant="outline"
												size="sm"
												onclick={handleCfSync}
												disabled={cfSyncLoading}
											>
												{#if cfSyncLoading}
													<Loader2 class="mr-2 h-4 w-4 animate-spin" />
												{:else}
													<RefreshCw class="mr-2 h-4 w-4" />
												{/if}
												Sync Now
											</Button>
											<Button
												variant="outline"
												size="sm"
												class="text-destructive hover:text-destructive"
												onclick={() => (cfRemoveOpen = true)}
											>
												<Trash2 class="mr-2 h-4 w-4" />
												Remove
											</Button>
										</div>
									</div>
									{#if cfConfig.last_sync_error}
										<div class="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">
											{cfConfig.last_sync_error}
										</div>
									{/if}
									<div class="flex items-center gap-6">
										<div class="flex items-center gap-2">
											<Switch
												checked={cfConfig.enabled}
												onCheckedChange={(v) => handleCfToggle('enabled', v)}
											/>
											<span class="text-sm">Enabled</span>
										</div>
										<div class="flex items-center gap-2">
											<Switch
												checked={cfConfig.proxy_default}
												onCheckedChange={(v) => handleCfToggle('proxy_default', v)}
											/>
											<span class="text-sm">Proxy by default</span>
										</div>
									</div>
								</div>
							{:else}
								<!-- Setup State -->
								<div class="space-y-3">
									<p class="text-sm text-muted-foreground">
										Sync DNS records to Cloudflare for CDN and DDoS protection. Records are managed here and pushed to Cloudflare automatically.
									</p>
									<div class="flex items-center gap-2">
										<Input
											type="password"
											placeholder="Cloudflare API Token"
											bind:value={cfSetupToken}
											class="max-w-md"
										/>
										<Button
											onclick={handleCfSetup}
											disabled={cfSetupLoading || !cfSetupToken.trim()}
										>
											{#if cfSetupLoading}
												<Loader2 class="mr-2 h-4 w-4 animate-spin" />
											{/if}
											Connect
										</Button>
									</div>
								</div>
							{/if}
						</Card.Content>
					</Card.Root>

					<!-- Cloudflare Protection (proxy + origin lockdown) -->
					{#if cfConfig}
						<Card.Root data-testid="cf-protection">
							<Card.Header class="pb-3">
								<div class="flex items-center justify-between gap-2">
									<div class="flex items-center gap-2">
										<ShieldCheck class="h-5 w-5 text-orange-500" />
										<Card.Title class="text-base">Cloudflare protection</Card.Title>
									</div>
									<Button
										variant="ghost"
										size="sm"
										onclick={loadCfProtection}
										disabled={cfProtectionLoading || cfProtectionBusy}
										aria-label="Check again"
									>
										<RefreshCw class="h-4 w-4 {cfProtectionLoading ? 'animate-spin' : ''}" />
									</Button>
								</div>
								<Card.Description>
									Cloudflare's firewall only protects visitors that come through Cloudflare.
								</Card.Description>
							</Card.Header>
							<Card.Content>
								{#if cfProtectionLoading && !cfProtection}
									<Skeleton class="h-24 w-full" />
								{:else if cfProtection}
									<div class="space-y-4">
										<div class="flex items-start justify-between gap-4">
											<div class="space-y-1">
												<Label for="cf-proxy-switch" class="text-sm font-medium">
													Send visitors through Cloudflare
												</Label>
												<p class="text-xs text-muted-foreground">
													Cloudflare's firewall then blocks attacks like PHP2Shell before they reach this server.
												</p>
											</div>
											<Switch
												id="cf-proxy-switch"
												bind:checked={
													() => cfProtection?.proxied ?? false, (v) => handleCfProxyChange(v)
												}
												disabled={!cfProtection.can_change_proxy || cfProtectionBusy}
											/>
										</div>
										<Separator />
										<div class="flex items-start justify-between gap-4">
											<div class="space-y-1">
												<Label for="cf-lockdown-switch" class="text-sm font-medium">
													Only accept visitors that come through Cloudflare
												</Label>
												<p class="text-xs text-muted-foreground">
													Blocks attackers who use the server's IP address directly.
												</p>
												{#if !cfProtection.lockdown && !cfProtection.can_enable_lockdown}
													<p class="text-xs text-muted-foreground">
														Not available yet: {cfProtection.lockdown_blockers.join('; ')}.
													</p>
												{/if}
											</div>
											<Switch
												id="cf-lockdown-switch"
												bind:checked={
													() => cfProtection?.lockdown ?? false, (v) => handleCfLockdownChange(v)
												}
												disabled={cfProtectionBusy ||
													(!cfProtection.lockdown && !cfProtection.can_enable_lockdown)}
											/>
										</div>

										{#if cfProtection.records.length > 0}
											<div class="divide-y rounded-md border">
												{#each cfProtection.records as r (r.name + r.record_type + r.content)}
													<div class="flex items-center justify-between gap-3 px-3 py-2">
														<span class="min-w-0 truncate font-mono text-xs">
															{r.name}
															<span class="text-muted-foreground">{r.record_type} {r.content}</span>
														</span>
														{#if r.proxied}
															<Badge variant="secondary" class="shrink-0 gap-1">
																<Cloud class="h-3 w-3 text-orange-500" />
																Through Cloudflare
															</Badge>
														{:else}
															<Badge variant="outline" class="shrink-0 gap-1">
																<CloudOff class="h-3 w-3" />
																Direct (DNS only)
															</Badge>
														{/if}
													</div>
												{/each}
											</div>
										{/if}

										{#if cfProtection.problems.length > 0}
											<ul class="space-y-1 text-sm text-amber-700 dark:text-amber-400">
												{#each cfProtection.problems as p (p)}
													<li class="flex items-start gap-2">
														<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
														<span>{p}</span>
													</li>
												{/each}
											</ul>
										{/if}
										{#if cfProtection.next_step}
											<p class="text-sm text-muted-foreground">
												<span class="font-medium text-foreground">Next:</span>
												{cfProtection.next_step}
											</p>
										{/if}
									</div>
								{/if}
							</Card.Content>
						</Card.Root>

						<ConfirmDialog
							bind:open={cfProxyOffOpen}
							title="Stop sending visitors through Cloudflare?"
							description={cfProtection?.lockdown
								? "Visitors will reach this server directly and Cloudflare's firewall will no longer protect the site. Lockdown is switched off first."
								: "Visitors will reach this server directly and Cloudflare's firewall will no longer protect the site."}
							confirmLabel="Turn off"
							onConfirm={() => setCfProxy(false)}
						/>
					{/if}

					<!-- DNS Records Card -->
					<Card.Root>
						<Card.Header>
							<div class="flex items-center justify-between">
								<div>
									<Card.Title>DNS Records</Card.Title>
									<Card.Description>
										Manage DNS records for this domain.
									</Card.Description>
								</div>
								<Button onclick={openDnsCreateDialog}>
									<Plus class="mr-2 h-4 w-4" />
									Add Record
								</Button>
							</div>
						</Card.Header>
						<Card.Content>
							{#if dnsLoading}
								<div class="space-y-3">
									<Skeleton class="h-10 w-full" />
									{#each Array(3) as _, i (i)}
										<Skeleton class="h-12 w-full" />
									{/each}
								</div>
							{:else if dnsRecords.length === 0}
								<EmptyState
									icon={Network}
									title="No DNS records"
									description="Add your first DNS record to configure name resolution for this domain."
								>
									{#snippet actions()}
										<Button onclick={openDnsCreateDialog}>
											<Plus class="mr-2 h-4 w-4" />
											Add Record
										</Button>
									{/snippet}
								</EmptyState>
							{:else}
								<div class="rounded-md border overflow-x-auto">
									<Table.Root>
										<Table.Header>
											<Table.Row>
												<Table.Head>Type</Table.Head>
												<Table.Head>Name</Table.Head>
												<Table.Head>Content</Table.Head>
												<Table.Head>TTL</Table.Head>
												<Table.Head>Priority</Table.Head>
												{#if cfConfig}
													<Table.Head class="w-[50px]">CF</Table.Head>
												{/if}
												<Table.Head class="w-[100px]">Actions</Table.Head>
											</Table.Row>
										</Table.Header>
										<Table.Body>
											{#each dnsRecords as record (record.id)}
												<Table.Row>
													<Table.Cell>
														<Badge variant="outline">{record.record_type}</Badge>
													</Table.Cell>
													<Table.Cell class="font-mono text-sm">
														{record.name}
													</Table.Cell>
													<Table.Cell class="max-w-[300px] truncate font-mono text-sm">
														{record.content}
													</Table.Cell>
													<Table.Cell class="text-sm text-muted-foreground">
														{record.ttl ?? 3600}
													</Table.Cell>
													<Table.Cell class="text-sm text-muted-foreground">
														{#if record.priority !== null}
															{record.priority}
														{:else}
															<span class="text-muted-foreground/50">--</span>
														{/if}
													</Table.Cell>
													{#if cfConfig}
														<Table.Cell>
															{#if ['A', 'AAAA', 'CNAME'].includes(record.record_type)}
																<button
																	class="cursor-pointer p-1 rounded hover:bg-muted transition-colors"
																	onclick={() => toggleCfProxied(record)}
																	title={record.cf_proxied ? 'Proxied (click to toggle)' : 'DNS only (click to toggle)'}
																>
																	{#if record.cf_proxied}
																		<Cloud class="h-4 w-4 text-orange-500" />
																	{:else}
																		<CloudOff class="h-4 w-4 text-muted-foreground" />
																	{/if}
																</button>
															{:else}
																<span class="text-muted-foreground/50">--</span>
															{/if}
														</Table.Cell>
													{/if}
													<Table.Cell>
														<div class="flex items-center gap-1">
															<Button
																variant="ghost"
																size="icon"
																class="h-8 w-8"
																onclick={() => openDnsEditDialog(record)}
															>
																<Pencil class="h-4 w-4" />
																<span class="sr-only">Edit</span>
															</Button>
															<Button
																variant="ghost"
																size="icon"
																class="h-8 w-8 text-destructive hover:text-destructive"
																onclick={() => confirmDeleteDns(record)}
															>
																<Trash2 class="h-4 w-4" />
																<span class="sr-only">Delete</span>
															</Button>
														</div>
													</Table.Cell>
												</Table.Row>
											{/each}
										</Table.Body>
									</Table.Root>
								</div>
							{/if}
						</Card.Content>
					</Card.Root>
				</div>

				<!-- CF Remove Confirmation -->
				<ConfirmDialog
					bind:open={cfRemoveOpen}
					title="Remove Cloudflare"
					description="This will disconnect Cloudflare DNS sync for this domain. Records will remain in Cloudflare but will no longer be managed from this panel."
					onConfirm={handleCfRemove}
				/>
			</Tabs.Content>

			<!-- Cache Tab -->
			<Tabs.Content value="cache">
				<div class="space-y-6">
					{#if cacheLoading}
						<div class="space-y-4">
							<Skeleton class="h-20 w-full" />
							<Skeleton class="h-48 w-full" />
						</div>
					{:else if cacheInfo}
						<!-- Cache Status -->
						<Card.Root>
							<Card.Content class="flex items-center gap-4">
								<div class="rounded-lg bg-blue-500/10 p-2">
									<HardDrive class="h-5 w-5 text-blue-500" />
								</div>
								<div class="flex-1">
									<p class="text-lg font-semibold">{formatBytes(cacheInfo.size_bytes)}</p>
									<p class="text-sm text-muted-foreground">Cache Size</p>
								</div>
								<Badge variant={cacheInfo.settings.cache_enabled ? 'default' : 'secondary'}>
									{cacheInfo.settings.cache_enabled ? 'Cache Enabled' : 'Cache Disabled'}
								</Badge>
							</Card.Content>
						</Card.Root>

						<!-- Cache Settings -->
						<Card.Root>
							<Card.Header>
								<Card.Title>Cache Settings</Card.Title>
								<Card.Description>
									Configure the Nginx cache module for this domain.
								</Card.Description>
							</Card.Header>
							<Card.Content class="space-y-6">
								<div class="flex items-center justify-between">
									<div>
										<Label for="cache-public">Enable Public Cache</Label>
										<p class="text-sm text-muted-foreground">
											Cache publicly accessible responses for this domain.
										</p>
									</div>
									<Switch id="cache-public" bind:checked={cacheEnabled} disabled={cacheSaving} />
								</div>
								<div class="flex items-center justify-between">
									<div>
										<Label for="cache-private">Enable Private Cache</Label>
										<p class="text-sm text-muted-foreground">
											Cache per-user (cookie-based) responses.
										</p>
									</div>
									<Switch id="cache-private" bind:checked={cachePrivateEnabled} disabled={cacheSaving} />
								</div>
								<Separator />
								<div class="grid gap-4 sm:grid-cols-2">
									<div class="grid gap-2">
										<Label for="cache-ttl">Public Cache TTL (seconds)</Label>
										<Input
											id="cache-ttl"
											type="number"
											min="0"
											max="2592000"
											bind:value={cacheExpire}
											disabled={cacheSaving}
										/>
									</div>
									<div class="grid gap-2">
										<Label for="cache-private-ttl">Private Cache TTL (seconds)</Label>
										<Input
											id="cache-private-ttl"
											type="number"
											min="0"
											max="2592000"
											bind:value={cachePrivateExpire}
											disabled={cacheSaving}
										/>
									</div>
								</div>
								<div class="grid gap-2">
									<Label for="cache-max-obj">Max Cache Object Size (MB)</Label>
									<Input
										id="cache-max-obj"
										type="number"
										min="1"
										max="100"
										bind:value={cacheMaxObjSize}
										disabled={cacheSaving}
										class="max-w-xs"
									/>
								</div>
								<div class="grid gap-2">
									<Label for="cache-exclude">Excluded URLs (one per line)</Label>
									<Textarea
										id="cache-exclude"
										placeholder="/wp-admin&#10;/wp-login.php&#10;/checkout"
										bind:value={cacheNoCacheUrls}
										disabled={cacheSaving}
										rows={4}
										class="font-mono text-sm"
									/>
									<p class="text-xs text-muted-foreground">
										URLs matching these patterns will not be cached.
									</p>
								</div>
							</Card.Content>
							<Card.Footer class="flex gap-3">
								<Button onclick={handleSaveCacheSettings} disabled={cacheSaving}>
									{#if cacheSaving}
										<Loader2 class="mr-2 h-4 w-4 animate-spin" />
									{/if}
									Save Settings
								</Button>
								<Button
									variant="outline"
									onclick={() => (cachePurgeOpen = true)}
									disabled={cachePurging}
								>
									{#if cachePurging}
										<Loader2 class="mr-2 h-4 w-4 animate-spin" />
									{:else}
										<Trash2 class="mr-2 h-4 w-4" />
									{/if}
									Purge Cache
								</Button>
								</Card.Footer>
						</Card.Root>
					{:else}
						<Card.Root>
							<Card.Content class="py-8 text-center">
								<Zap class="mx-auto h-12 w-12 text-muted-foreground" />
								<p class="mt-2 text-muted-foreground">Unable to load cache settings.</p>
								<Button variant="outline" class="mt-4" onclick={loadCacheInfo}>Retry</Button>
							</Card.Content>
						</Card.Root>
					{/if}
				</div>
			</Tabs.Content>

			<!-- PHP Tab -->
			<Tabs.Content value="php">
				<div class="space-y-6">
					{#if phpLoading}
						<div class="space-y-4">
							<Skeleton class="h-20 w-full" />
							<Skeleton class="h-48 w-full" />
						</div>
					{:else}
						<!-- PHP Configuration Card -->
						<Card.Root>
							<Card.Header>
								<Card.Title>PHP Configuration</Card.Title>
								<Card.Description>
									Manage PHP settings for this domain. Changes apply to this site's PHP right away.
								</Card.Description>
							</Card.Header>
							<Card.Content class="space-y-6">
								<!-- Memory & Execution -->
								<div class="grid gap-4 sm:grid-cols-2">
									<div class="grid gap-2">
										<Label for="php-memory">Memory Limit</Label>
										<Select.Root type="single" bind:value={phpMemoryLimit}>
											<Select.Trigger id="php-memory" class="w-full" disabled={phpSaving}>
												{phpMemoryLimit}
											</Select.Trigger>
											<Select.Content>
												<Select.Item value="64M">64M</Select.Item>
												<Select.Item value="128M">128M</Select.Item>
												<Select.Item value="256M">256M</Select.Item>
												<Select.Item value="512M">512M</Select.Item>
												<Select.Item value="1G">1G</Select.Item>
												<Select.Item value="2G">2G</Select.Item>
											</Select.Content>
										</Select.Root>
									</div>
									<div class="grid gap-2">
										<Label for="php-max-exec">Max Execution Time (seconds)</Label>
										<Input
											id="php-max-exec"
											type="number"
											min="0"
											max="86400"
											bind:value={phpMaxExecutionTime}
											disabled={phpSaving}
										/>
									</div>
								</div>
								<div class="grid gap-4 sm:grid-cols-2">
									<div class="grid gap-2">
										<Label for="php-max-input-time">Max Input Time (seconds)</Label>
										<Input
											id="php-max-input-time"
											type="number"
											min="-1"
											max="86400"
											bind:value={phpMaxInputTime}
											disabled={phpSaving}
										/>
										<p class="text-xs text-muted-foreground">-1 for no limit</p>
									</div>
									<div class="grid gap-2">
										<Label for="php-max-input-vars">Max Input Vars</Label>
										<Input
											id="php-max-input-vars"
											type="number"
											min="0"
											max="100000"
											bind:value={phpMaxInputVars}
											disabled={phpSaving}
										/>
									</div>
								</div>

								<Separator />

								<!-- Upload Settings -->
								<div class="grid gap-4 sm:grid-cols-2">
									<div class="grid gap-2">
										<Label for="php-post-max">Post Max Size</Label>
										<Select.Root type="single" bind:value={phpPostMaxSize}>
											<Select.Trigger id="php-post-max" class="w-full" disabled={phpSaving}>
												{phpPostMaxSize}
											</Select.Trigger>
											<Select.Content>
												<Select.Item value="8M">8M</Select.Item>
												<Select.Item value="16M">16M</Select.Item>
												<Select.Item value="32M">32M</Select.Item>
												<Select.Item value="64M">64M</Select.Item>
												<Select.Item value="128M">128M</Select.Item>
												<Select.Item value="256M">256M</Select.Item>
												<Select.Item value="512M">512M</Select.Item>
											</Select.Content>
										</Select.Root>
									</div>
									<div class="grid gap-2">
										<Label for="php-upload-max">Upload Max Filesize</Label>
										<Select.Root type="single" bind:value={phpUploadMaxFilesize}>
											<Select.Trigger id="php-upload-max" class="w-full" disabled={phpSaving}>
												{phpUploadMaxFilesize}
											</Select.Trigger>
											<Select.Content>
												<Select.Item value="8M">8M</Select.Item>
												<Select.Item value="16M">16M</Select.Item>
												<Select.Item value="32M">32M</Select.Item>
												<Select.Item value="64M">64M</Select.Item>
												<Select.Item value="128M">128M</Select.Item>
												<Select.Item value="256M">256M</Select.Item>
												<Select.Item value="512M">512M</Select.Item>
											</Select.Content>
										</Select.Root>
									</div>
								</div>
								<div class="grid gap-2 max-w-xs">
									<Label for="php-max-uploads">Max File Uploads</Label>
									<Input
										id="php-max-uploads"
										type="number"
										min="0"
										max="10000"
										bind:value={phpMaxFileUploads}
										disabled={phpSaving}
									/>
								</div>

								<Separator />

								<!-- Error Handling -->
								<div class="flex items-center justify-between">
									<div>
										<Label for="php-display-errors">Display Errors</Label>
										<p class="text-sm text-muted-foreground">
											Show PHP errors in browser output. Disable in production.
										</p>
									</div>
									<Switch id="php-display-errors" bind:checked={phpDisplayErrors} disabled={phpSaving} />
								</div>
								<div class="grid gap-2">
									<Label for="php-error-reporting">Error Reporting</Label>
									<Select.Root type="single" bind:value={phpErrorReporting}>
										<Select.Trigger id="php-error-reporting" class="w-full max-w-md" disabled={phpSaving}>
											{phpErrorReporting === 'E_ALL & ~E_DEPRECATED & ~E_STRICT'
												? 'Production (E_ALL & ~E_DEPRECATED & ~E_STRICT)'
												: phpErrorReporting === 'E_ALL'
													? 'Development (E_ALL)'
													: phpErrorReporting === 'E_ALL & ~E_NOTICE'
														? 'Production Relaxed (E_ALL & ~E_NOTICE)'
														: phpErrorReporting}
										</Select.Trigger>
										<Select.Content>
											<Select.Item value="E_ALL & ~E_DEPRECATED & ~E_STRICT">Production (E_ALL & ~E_DEPRECATED & ~E_STRICT)</Select.Item>
											<Select.Item value="E_ALL">Development (E_ALL)</Select.Item>
											<Select.Item value="E_ALL & ~E_NOTICE">Production Relaxed (E_ALL & ~E_NOTICE)</Select.Item>
										</Select.Content>
									</Select.Root>
								</div>

								<Separator />

								<!-- Other Settings -->
								<div class="grid gap-4 sm:grid-cols-2">
									<div class="grid gap-2">
										<Label for="php-timezone">Timezone</Label>
										<Input
											id="php-timezone"
											type="text"
											placeholder="UTC"
											bind:value={phpDateTimezone}
											disabled={phpSaving}
										/>
										<p class="text-xs text-muted-foreground">e.g. UTC, Asia/Vientiane, America/New_York</p>
									</div>
									<div class="grid gap-2">
										<Label for="php-session-gc">Session GC Maxlifetime (seconds)</Label>
										<Input
											id="php-session-gc"
											type="number"
											min="0"
											max="604800"
											bind:value={phpSessionGcMaxlifetime}
											disabled={phpSaving}
										/>
									</div>
								</div>
							</Card.Content>
							<Card.Footer class="flex gap-3">
								<Button onclick={handleSavePhpSettings} disabled={phpSaving}>
									{#if phpSaving}
										<Loader2 class="mr-2 h-4 w-4 animate-spin" />
									{/if}
									<Save class="mr-2 h-4 w-4" />
									Save Settings
								</Button>
								<Button
									variant="outline"
									onclick={handleResetPhpSettings}
									disabled={phpResetting}
								>
									{#if phpResetting}
										<Loader2 class="mr-2 h-4 w-4 animate-spin" />
									{:else}
										<RotateCcw class="mr-2 h-4 w-4" />
									{/if}
									Reset to Defaults
								</Button>
							</Card.Footer>
						</Card.Root>

						<!-- PHP Extensions Card -->
						<Card.Root>
							<Card.Header>
								<div class="flex items-center justify-between">
									<div>
										<Card.Title>PHP Extensions</Card.Title>
										<Card.Description>
											Loaded PHP extensions for this domain's PHP version. Extensions are shared across
											all domains using the same PHP version.
										</Card.Description>
									</div>
									{#if domain}
										<Badge variant="outline" class="text-sm">
											PHP {domain.php_version ?? '8.3'}
										</Badge>
									{/if}
								</div>
							</Card.Header>
							<Card.Content>
								{#if phpExtLoading}
									<div class="space-y-2">
										<Skeleton class="h-8 w-full" />
										<Skeleton class="h-8 w-full" />
										<Skeleton class="h-8 w-full" />
									</div>
								{:else if phpExtensions && phpExtensions.extensions.length > 0}
									<div class="grid grid-cols-2 gap-1 sm:grid-cols-3 md:grid-cols-4">
										{#each phpExtensions.extensions as ext}
											<div class="rounded-md border px-3 py-1.5 text-sm font-mono">
												{ext.name}
											</div>
										{/each}
									</div>
									<p class="mt-4 text-xs text-muted-foreground">
										{phpExtensions.extensions.length} extensions loaded
									</p>
								{:else}
									<p class="text-muted-foreground">No extensions data available.</p>
								{/if}
							</Card.Content>
						</Card.Root>
					{/if}
				</div>
			</Tabs.Content>

			<!-- Analytics Tab -->
			<Tabs.Content value="analytics">
				<SiteAnalytics {domainId}>
					{#snippet actions()}
						<Button
							variant="outline"
							size="sm"
							onclick={openDetailedReport}
							disabled={analyticsReportLoading}
						>
							{#if analyticsReportLoading}
								<Loader2 class="mr-2 h-4 w-4 animate-spin" />
							{:else}
								<ExternalLink class="mr-2 h-4 w-4" />
							{/if}
							Detailed report
						</Button>
					{/snippet}
				</SiteAnalytics>
			</Tabs.Content>

			<!-- Load Balancer Tab -->
			<Tabs.Content value="load-balancer">
				<Card.Root>
					<Card.Header>
						<div class="flex items-center justify-between">
							<div>
								<Card.Title>Load Balancers</Card.Title>
								<Card.Description>
									Distribute traffic across multiple backend servers for high availability and scaling.
								</Card.Description>
							</div>
							<Button onclick={openCreateLb}>
								<Plus class="mr-2 h-4 w-4" />
								Create Load Balancer
							</Button>
						</div>
					</Card.Header>
					<Card.Content>
						{#if lbLoading}
							<div class="space-y-3">
								<Skeleton class="h-10 w-full" />
								{#each Array(2) as _, i (i)}
									<Skeleton class="h-24 w-full" />
								{/each}
							</div>
						{:else if lbData.length === 0}
							<EmptyState
								icon={Scale}
								title="No load balancers"
								description="Create a load balancer to distribute traffic across multiple backend servers."
							>
								{#snippet actions()}
									<Button onclick={openCreateLb}>
										<Plus class="mr-2 h-4 w-4" />
										Create Load Balancer
									</Button>
								{/snippet}
							</EmptyState>
						{:else}
							<div class="space-y-6">
								{#each lbData as lb (lb.id)}
									<div class="rounded-lg border p-4 space-y-4">
										<!-- LB Header -->
										<div class="flex items-center justify-between">
											<div class="flex items-center gap-3">
												<h3 class="text-lg font-semibold">{lb.name}</h3>
												<Badge variant="secondary">{strategyLabel(lb.strategy)}</Badge>
												<Badge variant="outline">{lb.context_path}</Badge>
												{#if lb.sticky_sessions}
													<Badge variant="outline">Sticky</Badge>
												{/if}
											</div>
											<div class="flex items-center gap-2">
												<Switch
													checked={lb.enabled}
													onCheckedChange={() => handleToggleLb(lb)}
												/>
												<Button variant="ghost" size="sm" onclick={() => openEditLb(lb)} aria-label="Edit load balancer">
													<Pencil class="h-4 w-4" />
												</Button>
												<Button
													variant="ghost"
													size="sm"
													aria-label="Delete load balancer"
													onclick={() => {
														lbDeleteTarget = lb;
														lbDeleteOpen = true;
													}}
												>
													<Trash2 class="h-4 w-4 text-red-500" />
												</Button>
											</div>
										</div>

										{#if lb.context_path === '/'}
											<div class="flex items-center gap-2 rounded-md bg-yellow-500/10 p-2 text-sm text-yellow-600 dark:text-yellow-400">
												<AlertTriangle class="h-4 w-4 shrink-0" />
												Root path — overrides default PHP/static serving for this domain.
											</div>
										{/if}

										<!-- Backend Table -->
										<div class="rounded-md border">
											<Table.Root>
												<Table.Header>
													<Table.Row>
														<Table.Head>Label</Table.Head>
														<Table.Head>Address</Table.Head>
														<Table.Head class="text-center">Weight</Table.Head>
														<Table.Head class="text-center">Max Conns</Table.Head>
														<Table.Head class="text-center">Health</Table.Head>
														<Table.Head class="text-center">Enabled</Table.Head>
														<Table.Head class="text-right">Actions</Table.Head>
													</Table.Row>
												</Table.Header>
												<Table.Body>
													{#each lb.backends as backend (backend.id)}
														<Table.Row>
															<Table.Cell class="font-medium">
																{backend.label ?? '—'}
															</Table.Cell>
															<Table.Cell class="font-mono text-sm">
																{backend.address}
															</Table.Cell>
															<Table.Cell class="text-center">{backend.weight}</Table.Cell>
															<Table.Cell class="text-center">{backend.max_connections}</Table.Cell>
															<Table.Cell class="text-center">
																<div class="flex items-center justify-center gap-1.5" title={backend.health_status === 'unhealthy' ? (backend.last_health_error ?? 'Unhealthy') : backend.health_status}>
																	<span class="inline-block h-2.5 w-2.5 rounded-full {healthDot(backend.health_status)}"></span>
																	<span class="text-xs capitalize">{backend.health_status}</span>
																</div>
															</Table.Cell>
															<Table.Cell class="text-center">
																{#if backend.enabled}
																	<Badge variant="secondary">Yes</Badge>
																{:else}
																	<Badge variant="outline">No</Badge>
																{/if}
															</Table.Cell>
															<Table.Cell class="text-right">
																<div class="flex items-center justify-end gap-1">
																	<Button variant="ghost" size="sm" onclick={() => openEditBackend(lb, backend)} aria-label="Edit backend">
																		<Pencil class="h-3.5 w-3.5" />
																	</Button>
																	<Button
																		variant="ghost"
																		size="sm"
																		aria-label="Remove backend"
																		onclick={() => {
																			lbBackendParent = lb;
																			lbBackendDeleteTarget = backend;
																			lbBackendDeleteOpen = true;
																		}}
																	>
																		<Trash2 class="h-3.5 w-3.5 text-red-500" />
																	</Button>
																</div>
															</Table.Cell>
														</Table.Row>
													{:else}
														<Table.Row>
															<Table.Cell colspan={7} class="text-center text-muted-foreground py-4">
																No backends configured. Add a backend to start load balancing.
															</Table.Cell>
														</Table.Row>
													{/each}
												</Table.Body>
											</Table.Root>
										</div>

										<!-- LB Footer actions -->
										<div class="flex items-center justify-between">
											<Button variant="outline" size="sm" onclick={() => openAddBackend(lb)}>
												<Plus class="mr-2 h-3.5 w-3.5" />
												Add Backend
											</Button>
											{#if lb.health_check_enabled}
												<Button
													variant="outline"
													size="sm"
													onclick={() => handleCheckHealth(lb)}
													disabled={lbHealthLoading === lb.id}
												>
													{#if lbHealthLoading === lb.id}
														<Loader2 class="mr-2 h-3.5 w-3.5 animate-spin" />
													{:else}
														<Heart class="mr-2 h-3.5 w-3.5" />
													{/if}
													Check Health
												</Button>
											{/if}
										</div>
									</div>
								{/each}
							</div>
						{/if}
					</Card.Content>
				</Card.Root>
			</Tabs.Content>

			<!-- Info Tab -->
			<Tabs.Content value="info">
				<Card.Root>
					<Card.Header>
						<Card.Title>Domain Information</Card.Title>
						<Card.Description>
							Read-only details about this domain.
						</Card.Description>
					</Card.Header>
					<Card.Content>
						<dl class="grid gap-4 sm:grid-cols-2">
							<div class="space-y-1">
								<dt class="text-sm font-medium text-muted-foreground">Domain ID</dt>
								<dd class="font-mono text-sm">{domain.id}</dd>
							</div>
							<div class="space-y-1">
								<dt class="text-sm font-medium text-muted-foreground">Account ID</dt>
								<dd class="font-mono text-sm">{domain.account_id}</dd>
							</div>
							<div class="space-y-1">
								<dt class="text-sm font-medium text-muted-foreground">Type</dt>
								<dd><StatusBadge status={domain.domain_type} /></dd>
							</div>
							<div class="space-y-1">
								<dt class="text-sm font-medium text-muted-foreground">Status</dt>
								<dd><StatusBadge status={domain.status ?? 'active'} /></dd>
							</div>
							{#if domain.parent_domain_id}
								<div class="space-y-1">
									<dt class="text-sm font-medium text-muted-foreground">Parent Domain ID</dt>
									<dd class="font-mono text-sm">{domain.parent_domain_id}</dd>
								</div>
							{/if}
							<div class="space-y-1">
								<dt class="text-sm font-medium text-muted-foreground">Created</dt>
								<dd class="text-sm">
									{formatDate(domain.created_at)}
									<span class="text-muted-foreground">({relativeTime(domain.created_at)})</span>
								</dd>
							</div>
							<div class="space-y-1">
								<dt class="text-sm font-medium text-muted-foreground">Updated</dt>
								<dd class="text-sm">
									{formatDate(domain.updated_at)}
									<span class="text-muted-foreground">({relativeTime(domain.updated_at)})</span>
								</dd>
							</div>
						</dl>
					</Card.Content>
				</Card.Root>
			</Tabs.Content>
		</Tabs.Root>
	{/if}
</div>

<!-- Upload Certificate Dialog -->
<Dialog.Root bind:open={uploadDialogOpen}>
	<Dialog.Content class="sm:max-w-lg">
		<Dialog.Header>
			<Dialog.Title>Upload Custom Certificate</Dialog.Title>
			<Dialog.Description>
				Paste your SSL certificate, private key, and optional CA bundle in PEM format.
			</Dialog.Description>
		</Dialog.Header>

		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="upload-cert">Certificate (PEM)</Label>
				<Textarea
					id="upload-cert"
					placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
					bind:value={uploadCert}
					rows={5}
					class="font-mono text-xs"
				/>
			</div>

			<div class="grid gap-2">
				<Label for="upload-key">Private Key (PEM)</Label>
				<Textarea
					id="upload-key"
					placeholder="-----BEGIN PRIVATE KEY-----&#10;...&#10;-----END PRIVATE KEY-----"
					bind:value={uploadKey}
					rows={5}
					class="font-mono text-xs"
				/>
			</div>

			<div class="grid gap-2">
				<Label for="upload-ca">CA Bundle (PEM, optional)</Label>
				<Textarea
					id="upload-ca"
					placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
					bind:value={uploadCaBundle}
					rows={4}
					class="font-mono text-xs"
				/>
			</div>
		</div>

		<Dialog.Footer>
			<Button variant="outline" onclick={() => (uploadDialogOpen = false)}>Cancel</Button>
			<Button onclick={handleUploadCert} disabled={sslActionLoading}>
				{#if sslActionLoading}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{/if}
				Upload Certificate
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Remove SSL Confirmation -->
<ConfirmDialog
	bind:open={removeSslOpen}
	title="Remove SSL Certificate"
	description="Are you sure you want to remove the SSL certificate for this domain? The domain will no longer be accessible over HTTPS."
	confirmLabel="Remove SSL"
	onConfirm={handleRemoveSsl}
/>

<!-- DNS Record Dialog -->
<Dialog.Root bind:open={dnsDialogOpen}>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>
				{dnsDialogMode === 'create' ? 'Add DNS Record' : 'Edit DNS Record'}
			</Dialog.Title>
			<Dialog.Description>
				{dnsDialogMode === 'create'
					? 'Create a new DNS record for this domain.'
					: 'Update the DNS record values.'}
			</Dialog.Description>
		</Dialog.Header>

		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label>Record Type</Label>
				<Select.Root
					type="single"
					value={dnsFormType}
					onValueChange={(v) => { if (v) dnsFormType = v; }}
					disabled={dnsDialogMode === 'edit'}
				>
					<Select.Trigger class="w-full">
						{dnsFormType}
					</Select.Trigger>
					<Select.Content>
						{#each ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA', 'NS'] as type (type)}
							<Select.Item value={type} label={type}>{type}</Select.Item>
						{/each}
					</Select.Content>
				</Select.Root>
			</div>

			<div class="grid gap-2">
				<Label for="dns-name">Name</Label>
				<Input
					id="dns-name"
					placeholder="@ for root, or subdomain"
					bind:value={dnsFormName}
					disabled={dnsDialogMode === 'edit'}
				/>
			</div>

			<div class="grid gap-2">
				<Label for="dns-content">Content</Label>
				<Input
					id="dns-content"
					placeholder={dnsFormType === 'A' ? '192.168.1.1' : dnsFormType === 'AAAA' ? '2001:db8::1' : dnsFormType === 'CNAME' ? 'target.example.com' : dnsFormType === 'MX' ? 'mail.example.com' : dnsFormType === 'TXT' ? 'v=spf1 ...' : 'value'}
					bind:value={dnsFormContent}
				/>
			</div>

			<div class="grid gap-2">
				<Label for="dns-ttl">TTL (seconds)</Label>
				<Input
					id="dns-ttl"
					type="number"
					placeholder="3600"
					bind:value={dnsFormTtl}
				/>
			</div>

			{#if showPriority}
				<div class="grid gap-2">
					<Label for="dns-priority">Priority</Label>
					<Input
						id="dns-priority"
						type="number"
						placeholder="10"
						bind:value={dnsFormPriority}
					/>
				</div>
			{/if}
		</div>

		<Dialog.Footer>
			<Button variant="outline" onclick={() => (dnsDialogOpen = false)}>Cancel</Button>
			<Button onclick={handleDnsSave} disabled={dnsActionLoading}>
				{#if dnsActionLoading}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{/if}
				{dnsDialogMode === 'create' ? 'Add Record' : 'Save Changes'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- DNS Delete Confirmation -->
<ConfirmDialog
	bind:open={dnsDeleteOpen}
	title="Delete DNS Record"
	description="Are you sure you want to delete this {dnsDeleteTarget?.record_type ?? ''} record for &quot;{dnsDeleteTarget?.name ?? ''}&quot;? This action cannot be undone."
	confirmLabel="Delete Record"
	onConfirm={handleDeleteDns}
/>

<!-- Cache Purge Confirmation -->
<ConfirmDialog
	bind:open={cachePurgeOpen}
	title="Purge Domain Cache"
	description="This will delete all cached data for this domain. The site may experience a temporary performance dip while the cache rebuilds."
	confirmLabel="Purge Cache"
	onConfirm={handlePurgeCache}
/>

<!-- LB Create Dialog -->
<Dialog.Root bind:open={lbCreateOpen}>
	<Dialog.Content class="max-w-lg">
		<Dialog.Header>
			<Dialog.Title>Create Load Balancer</Dialog.Title>
			<Dialog.Description>
				Configure a reverse proxy load balancer for this domain.
			</Dialog.Description>
		</Dialog.Header>

		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="lb-name">Name</Label>
				<Input id="lb-name" placeholder="my-lb" bind:value={lbFormName} maxlength={64} />
			</div>

			<div class="grid gap-2">
				<Label for="lb-strategy">Strategy</Label>
				<Select.Root type="single" value={lbFormStrategy} onValueChange={(v) => { if (v) lbFormStrategy = v; }}>
					<Select.Trigger>
						{strategyLabel(lbFormStrategy)}
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="roundrobin">Round Robin</Select.Item>
						<Select.Item value="leastconn">Least Connections</Select.Item>
						<Select.Item value="iphash">IP Hash</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>

			<div class="flex items-center gap-2 rounded-md bg-yellow-500/10 p-2 text-sm text-yellow-600 dark:text-yellow-400">
				<AlertTriangle class="h-4 w-4 shrink-0" />
				The load balancer serves the whole domain (path /): it replaces the site's own PHP/static serving.
				Deleting the load balancer turns the domain back into a website.
			</div>

			<div class="flex items-center gap-2">
				<Switch id="lb-sticky" bind:checked={lbFormSticky} />
				<Label for="lb-sticky">Sticky Sessions</Label>
			</div>

			<Separator />

			<div class="flex items-center gap-2">
				<Switch id="lb-health" bind:checked={lbFormHealthEnabled} />
				<Label for="lb-health">Enable Health Checks</Label>
			</div>

			{#if lbFormHealthEnabled}
				<div class="grid gap-4 pl-4 border-l-2">
					<div class="grid gap-2">
						<Label for="lb-health-url">Health Check URL</Label>
						<Input id="lb-health-url" placeholder="/health" bind:value={lbFormHealthUrl} />
					</div>
					<div class="grid grid-cols-3 gap-2">
						<div class="grid gap-1">
							<Label for="lb-health-interval" class="text-xs">Interval (s)</Label>
							<Input id="lb-health-interval" type="number" bind:value={lbFormHealthInterval} />
						</div>
						<div class="grid gap-1">
							<Label for="lb-health-timeout" class="text-xs">Timeout (s)</Label>
							<Input id="lb-health-timeout" type="number" bind:value={lbFormHealthTimeout} />
						</div>
						<div class="grid gap-1">
							<Label for="lb-health-retries" class="text-xs">Retries</Label>
							<Input id="lb-health-retries" type="number" bind:value={lbFormHealthRetries} />
						</div>
					</div>
				</div>
			{/if}
		</div>

		<Dialog.Footer>
			<Button variant="outline" onclick={() => (lbCreateOpen = false)}>Cancel</Button>
			<Button onclick={handleCreateLb} disabled={lbActionLoading || !lbFormName}>
				{#if lbActionLoading}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{/if}
				Create
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- LB Edit Dialog -->
<Dialog.Root bind:open={lbEditOpen}>
	<Dialog.Content class="max-w-lg">
		<Dialog.Header>
			<Dialog.Title>Edit Load Balancer</Dialog.Title>
			<Dialog.Description>
				Update load balancer settings.
			</Dialog.Description>
		</Dialog.Header>

		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="lb-edit-name">Name</Label>
				<Input id="lb-edit-name" placeholder="my-lb" bind:value={lbFormName} maxlength={64} />
			</div>

			<div class="grid gap-2">
				<Label for="lb-edit-strategy">Strategy</Label>
				<Select.Root type="single" value={lbFormStrategy} onValueChange={(v) => { if (v) lbFormStrategy = v; }}>
					<Select.Trigger>
						{strategyLabel(lbFormStrategy)}
					</Select.Trigger>
					<Select.Content>
						<Select.Item value="roundrobin">Round Robin</Select.Item>
						<Select.Item value="leastconn">Least Connections</Select.Item>
						<Select.Item value="iphash">IP Hash</Select.Item>
					</Select.Content>
				</Select.Root>
			</div>

			<div class="flex items-center gap-2 rounded-md bg-yellow-500/10 p-2 text-sm text-yellow-600 dark:text-yellow-400">
				<AlertTriangle class="h-4 w-4 shrink-0" />
				The load balancer serves the whole domain (path /): it replaces the site's own PHP/static serving.
				Deleting the load balancer turns the domain back into a website.
			</div>

			<div class="flex items-center gap-2">
				<Switch id="lb-edit-sticky" bind:checked={lbFormSticky} />
				<Label for="lb-edit-sticky">Sticky Sessions</Label>
			</div>

			<Separator />

			<div class="flex items-center gap-2">
				<Switch id="lb-edit-health" bind:checked={lbFormHealthEnabled} />
				<Label for="lb-edit-health">Enable Health Checks</Label>
			</div>

			{#if lbFormHealthEnabled}
				<div class="grid gap-4 pl-4 border-l-2">
					<div class="grid gap-2">
						<Label for="lb-edit-health-url">Health Check URL</Label>
						<Input id="lb-edit-health-url" placeholder="/health" bind:value={lbFormHealthUrl} />
					</div>
					<div class="grid grid-cols-3 gap-2">
						<div class="grid gap-1">
							<Label for="lb-edit-health-interval" class="text-xs">Interval (s)</Label>
							<Input id="lb-edit-health-interval" type="number" bind:value={lbFormHealthInterval} />
						</div>
						<div class="grid gap-1">
							<Label for="lb-edit-health-timeout" class="text-xs">Timeout (s)</Label>
							<Input id="lb-edit-health-timeout" type="number" bind:value={lbFormHealthTimeout} />
						</div>
						<div class="grid gap-1">
							<Label for="lb-edit-health-retries" class="text-xs">Retries</Label>
							<Input id="lb-edit-health-retries" type="number" bind:value={lbFormHealthRetries} />
						</div>
					</div>
				</div>
			{/if}
		</div>

		<Dialog.Footer>
			<Button variant="outline" onclick={() => (lbEditOpen = false)}>Cancel</Button>
			<Button onclick={handleUpdateLb} disabled={lbActionLoading || !lbFormName}>
				{#if lbActionLoading}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{/if}
				Save Changes
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- LB Delete Confirmation -->
<ConfirmDialog
	bind:open={lbDeleteOpen}
	title="Delete Load Balancer"
	description="Are you sure you want to delete the load balancer &quot;{lbDeleteTarget?.name ?? ''}&quot;? This will remove all proxy configuration and restore normal serving."
	confirmLabel="Delete"
	onConfirm={handleDeleteLb}
/>

<!-- Add Backend Dialog -->
<Dialog.Root bind:open={lbBackendDialogOpen}>
	<Dialog.Content class="max-w-md">
		<Dialog.Header>
			<Dialog.Title>Add Backend Server</Dialog.Title>
			<Dialog.Description>
				Add a backend server to "{lbBackendParent?.name ?? ''}".
			</Dialog.Description>
		</Dialog.Header>

		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="be-label">Label (optional)</Label>
				<Input id="be-label" placeholder="primary, secondary..." bind:value={lbBackendFormLabel} />
			</div>
			<div class="grid gap-2">
				<Label for="be-address">Address (host:port)</Label>
				<Input id="be-address" placeholder="10.0.0.2:8080" bind:value={lbBackendFormAddress} />
			</div>
			<div class="grid grid-cols-2 gap-4">
				<div class="grid gap-2">
					<Label for="be-weight">Weight</Label>
					<Input id="be-weight" type="number" min="1" max="100" bind:value={lbBackendFormWeight} />
				</div>
				<div class="grid gap-2">
					<Label for="be-maxconns">Max Connections</Label>
					<Input id="be-maxconns" type="number" bind:value={lbBackendFormMaxConns} />
				</div>
			</div>
			<div class="grid grid-cols-2 gap-4">
				<div class="grid gap-2">
					<Label for="be-init-timeout">Init Timeout (s)</Label>
					<Input id="be-init-timeout" type="number" bind:value={lbBackendFormInitTimeout} />
				</div>
				<div class="grid gap-2">
					<Label for="be-retry-timeout">Retry Timeout (s)</Label>
					<Input id="be-retry-timeout" type="number" bind:value={lbBackendFormRetryTimeout} />
				</div>
			</div>
		</div>

		<Dialog.Footer>
			<Button variant="outline" onclick={() => (lbBackendDialogOpen = false)}>Cancel</Button>
			<Button onclick={handleAddBackend} disabled={lbActionLoading || !lbBackendFormAddress}>
				{#if lbActionLoading}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{/if}
				Add Backend
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Edit Backend Dialog -->
<Dialog.Root bind:open={lbBackendEditOpen}>
	<Dialog.Content class="max-w-md">
		<Dialog.Header>
			<Dialog.Title>Edit Backend Server</Dialog.Title>
			<Dialog.Description>
				Update backend server settings.
			</Dialog.Description>
		</Dialog.Header>

		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="be-edit-label">Label (optional)</Label>
				<Input id="be-edit-label" placeholder="primary, secondary..." bind:value={lbBackendFormLabel} />
			</div>
			<div class="grid gap-2">
				<Label for="be-edit-address">Address (host:port)</Label>
				<Input id="be-edit-address" placeholder="10.0.0.2:8080" bind:value={lbBackendFormAddress} />
			</div>
			<div class="grid grid-cols-2 gap-4">
				<div class="grid gap-2">
					<Label for="be-edit-weight">Weight</Label>
					<Input id="be-edit-weight" type="number" min="1" max="100" bind:value={lbBackendFormWeight} />
				</div>
				<div class="grid gap-2">
					<Label for="be-edit-maxconns">Max Connections</Label>
					<Input id="be-edit-maxconns" type="number" bind:value={lbBackendFormMaxConns} />
				</div>
			</div>
			<div class="grid grid-cols-2 gap-4">
				<div class="grid gap-2">
					<Label for="be-edit-init-timeout">Init Timeout (s)</Label>
					<Input id="be-edit-init-timeout" type="number" bind:value={lbBackendFormInitTimeout} />
				</div>
				<div class="grid gap-2">
					<Label for="be-edit-retry-timeout">Retry Timeout (s)</Label>
					<Input id="be-edit-retry-timeout" type="number" bind:value={lbBackendFormRetryTimeout} />
				</div>
			</div>
			<div class="flex items-center gap-2">
				<Switch id="be-edit-enabled" bind:checked={lbBackendFormEnabled} />
				<Label for="be-edit-enabled">Enabled</Label>
			</div>
		</div>

		<Dialog.Footer>
			<Button variant="outline" onclick={() => (lbBackendEditOpen = false)}>Cancel</Button>
			<Button onclick={handleUpdateBackend} disabled={lbActionLoading || !lbBackendFormAddress}>
				{#if lbActionLoading}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{/if}
				Save Changes
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Remove Backend Confirmation -->
<ConfirmDialog
	bind:open={lbBackendDeleteOpen}
	title="Remove Backend"
	description="Are you sure you want to remove the backend &quot;{lbBackendDeleteTarget?.label || lbBackendDeleteTarget?.address || ''}&quot;? This will take it out of the load balancer pool."
	confirmLabel="Remove"
	onConfirm={handleRemoveBackend}
/>

