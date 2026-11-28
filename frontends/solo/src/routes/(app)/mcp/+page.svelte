<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { apiKeysApi } from '$lib/api/api-keys';
	import type { ApiKey, ApiKeyCreated } from '$lib/types';
	import { relativeTime } from '$lib/utils/format';

	import PageHeader from '$lib/components/common/page-header.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';

	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Switch } from '$lib/components/ui/switch';
	import * as Select from '$lib/components/ui/select';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as Collapsible from '$lib/components/ui/collapsible';
	import * as DropdownMenu from '$lib/components/ui/dropdown-menu';
	import {
		Plug,
		Copy,
		Check,
		Plus,
		Key,
		MoreHorizontal,
		Pencil,
		ShieldOff,
		Trash2,
		Loader2,
		AlertTriangle,
		ChevronDown
	} from '@lucide/svelte';

	// ── Config format toggle ────────────────────────────────────────────
	let configFormat = $state<'claude' | 'openclaw'>('claude');
	let copiedOpenClaw = $state(false);

	function getBaseUrl(fullUrl: string): string {
		try { return new URL(fullUrl).origin; }
		catch {
			const idx = fullUrl.indexOf('/api/v1/mcp');
			return idx > 0 ? fullUrl.substring(0, idx) : fullUrl;
		}
	}

	// The key in copy-ready snippets: the full key right after it was created
	// (shown once), otherwise the placeholder — never the shortened prefix,
	// which looks like a key but does not work when copied.
	function snippetKey(): string {
		return createdKey?.raw_key ?? 'amira_key_YOUR_API_KEY_HERE';
	}

	function getOpenClawConfig(): string {
		const keyPlaceholder = snippetKey();
		const url = mcpUrl || '/api/v1/mcp';
		const base = getBaseUrl(url);
		return `# ~/.openclaw/openclaw.yaml
mcp:
  servers:
    amira:
      url: "${url}"
      headers:
        Authorization: "Bearer ${keyPlaceholder}"

plugins:
  "@amira/openclaw-skill":
    amiraUrl: "${base}"
    apiKey: "${keyPlaceholder}"`;
	}

	async function copyOpenClawConfig() {
		try {
			await navigator.clipboard.writeText(getOpenClawConfig());
			copiedOpenClaw = true;
			setTimeout(() => (copiedOpenClaw = false), 2000);
			toast.success('OpenClaw config copied to clipboard');
		} catch {
			toast.error('Failed to copy');
		}
	}

	// ── MCP Tools list ──────────────────────────────────────────────────
	const MCP_TOOLS = [
		// Read-only tools
		{ name: 'list_domains', description: 'List all domains owned by the user', category: 'read' },
		{ name: 'get_domain', description: 'Get detailed info about a domain', category: 'read' },
		{ name: 'list_databases', description: 'List all databases', category: 'read' },
		{ name: 'list_apps', description: 'List running Node.js/Python apps', category: 'read' },
		{ name: 'list_containers', description: 'List Docker containers', category: 'read' },
		{ name: 'get_disk_usage', description: 'Get disk usage summary', category: 'read' },
		{ name: 'get_logs', description: 'Get web server or app logs', category: 'read' },
		{ name: 'get_deploy_status', description: 'Get recent MCP deployment history', category: 'read' },
		// Deployment tools
		{ name: 'deploy_static', description: 'Deploy a static website (HTML/CSS/JS)', category: 'deploy' },
		{ name: 'deploy_nodejs', description: 'Deploy a Node.js app with PM2', category: 'deploy' },
		{ name: 'deploy_python', description: 'Deploy a Python app (gunicorn/uvicorn)', category: 'deploy' },
		{ name: 'deploy_docker', description: 'Deploy a Docker container', category: 'deploy' },
		{ name: 'deploy_compose', description: 'Deploy a Docker Compose stack', category: 'deploy' },
		{ name: 'deploy_php', description: 'Deploy a PHP app (Laravel, Drupal, or Composer project)', category: 'deploy' },
		{ name: 'deploy_ecommerce', description: 'Deploy ecommerce store (WooCommerce, PrestaShop, Bagisto)', category: 'deploy' },
		{ name: 'deploy_binary', description: 'Deploy a pre-built binary (Go, Rust, etc.) via systemd', category: 'deploy' },
		// Infrastructure tools
		{ name: 'create_domain', description: 'Create a new domain', category: 'infra' },
		{ name: 'configure_ssl', description: "Request Let's Encrypt SSL", category: 'infra' },
		{ name: 'create_database', description: 'Create a MySQL/PostgreSQL database', category: 'infra' },
		{ name: 'install_deps', description: 'Run npm/composer/pip install', category: 'infra' },
		{ name: 'restart_app', description: 'Restart a PM2 app', category: 'infra' },
		{ name: 'update_files', description: 'Update specific files in a domain', category: 'infra' },
		{ name: 'container_logs', description: 'Get Docker container logs', category: 'infra' },
		{ name: 'nginx_config', description: 'Read or write Nginx configuration for a domain', category: 'infra' },
		{ name: 'cron_list', description: 'List all cron jobs', category: 'infra' },
		{ name: 'cron_create', description: 'Create a new cron job', category: 'infra' },
		{ name: 'cron_update', description: 'Update an existing cron job', category: 'infra' },
		{ name: 'cron_delete', description: 'Delete a cron job', category: 'infra' },
		// WordPress tools
		{ name: 'wp_install', description: 'Install WordPress on a domain with security hardening', category: 'wordpress' },
		{ name: 'wp_info', description: 'Get WordPress installation overview (version, theme, plugins)', category: 'wordpress' },
		{ name: 'wp_deploy_theme', description: 'Deploy a custom WordPress theme by writing files', category: 'wordpress' },
		{ name: 'wp_deploy_plugin', description: 'Deploy a custom WordPress plugin by writing files', category: 'wordpress' },
		{ name: 'wp_content', description: 'Create, update, delete, or list posts, pages, and CPTs', category: 'wordpress' },
		{ name: 'wp_menu', description: 'Create and manage WordPress navigation menus', category: 'wordpress' },
		{ name: 'wp_theme', description: 'Manage themes from WordPress.org (install, activate, delete)', category: 'wordpress' },
		{ name: 'wp_plugin', description: 'Manage plugins from WordPress.org (install, activate, delete)', category: 'wordpress' },
		{ name: 'wp_option', description: 'Get or set WordPress options (site settings, permalinks)', category: 'wordpress' },
		{ name: 'wp_config', description: 'Manage wp-config.php constants and shuffle salts', category: 'wordpress' },
		{ name: 'wp_user', description: 'Manage WordPress users (create, update, delete, list)', category: 'wordpress' },
		{ name: 'wp_media', description: 'Import media from URLs, list or delete media items', category: 'wordpress' },
		{ name: 'wp_database', description: 'Database operations (search-replace, export, import, optimize)', category: 'wordpress' },
		{ name: 'wp_maintenance', description: 'Maintenance mode, core verify, cache flush, cron management', category: 'wordpress' },
		{ name: 'wp_export_import', description: 'Export or import WordPress content in WXR format', category: 'wordpress' }
	] as const;

	// ── State ────────────────────────────────────────────────────────────
	let loading = $state(true);
	let keys = $state<ApiKey[]>([]);
	let copied = $state(false);

	// Create dialog
	let createOpen = $state(false);
	let createLoading = $state(false);
	let createForm = $state({ name: '', fullAccess: true, scope: 'read', expires_at: '' });
	// Without Full Access a key gets one level (each includes the ones above it).
	const SCOPES: Record<string, string> = {
		read: 'Read only — view sites, files, logs',
		deploy: 'Deploy — read, plus deploy and run apps',
		manage: 'Manage — everything except admin and keys'
	};
	let createdKey = $state<ApiKeyCreated | null>(null);
	let copiedKey = $state(false);

	// Edit dialog
	let editOpen = $state(false);
	let editLoading = $state(false);
	let editTarget = $state<ApiKey | null>(null);
	let editForm = $state({ name: '', expires_at: '' });

	// Revoke confirmation
	let revokeOpen = $state(false);
	let revokeTarget = $state<ApiKey | null>(null);

	// Delete confirmation
	let deleteOpen = $state(false);
	let deleteTarget = $state<ApiKey | null>(null);

	// ── Derived ──────────────────────────────────────────────────────────
	let activeKeys = $derived(keys.filter((k) => !k.is_revoked && (!k.expires_at || new Date(k.expires_at) > new Date())));

	// ── Panel URL & MCP config ──────────────────────────────────────────
	let mcpUrl = $state('');
	let connectorUrl = $state('');

	// Fetch panel URLs from the API so they're always correct for this instance.
	// Solo uses port 443 as primary, so mcp_url and connector_url are the same.
	async function loadPanelUrls() {
		try {
			const res = await fetch('/api/v1/branding/panel-urls');
			if (res.ok) {
				const data = await res.json();
				mcpUrl = data.mcp_url;
				connectorUrl = data.connector_url;
				return;
			}
		} catch {
			// Network error — fall through to fallback.
		}
		// Fallback: use hostname with port 443 (no port in URL = standard HTTPS).
		const host = typeof window !== 'undefined' ? window.location.hostname : '';
		mcpUrl = host ? `https://${host}/api/v1/mcp` : '/api/v1/mcp';
		connectorUrl = mcpUrl;
	}

	function getMcpConfig() {
		const keyPlaceholder = snippetKey();
		return JSON.stringify(
			{
				mcpServers: {
					'amira-panel': {
						url: mcpUrl || '/api/v1/mcp',
						headers: {
							Authorization: `Bearer ${keyPlaceholder}`
						}
					}
				}
			},
			null,
			2
		);
	}

	async function copyConfig() {
		try {
			await navigator.clipboard.writeText(getMcpConfig());
			copied = true;
			setTimeout(() => (copied = false), 2000);
			toast.success('MCP config copied to clipboard');
		} catch {
			toast.error('Failed to copy');
		}
	}

	// Claude Code connects over HTTP with the same Bearer key (or OAuth sign-in).
	function getClaudeCodeCmd(): string {
		const keyPlaceholder = snippetKey();
		return `claude mcp add --transport http amira ${mcpUrl || '/api/v1/mcp'} \\\n  --header "Authorization: Bearer ${keyPlaceholder}"`;
	}

	function getClaudeCodeOAuthCmd(): string {
		return `claude mcp add --transport http amira ${connectorUrl || mcpUrl || '/api/v1/mcp'}`;
	}

	function getClaudeProjectJson(): string {
		const keyPlaceholder = snippetKey();
		return JSON.stringify(
			{
				mcpServers: {
					amira: {
						type: 'http',
						url: mcpUrl || '/api/v1/mcp',
						headers: { Authorization: `Bearer ${keyPlaceholder}` }
					}
				}
			},
			null,
			2
		);
	}

	async function copyText(text: string, message: string) {
		try {
			await navigator.clipboard.writeText(text);
			toast.success(message);
		} catch {
			toast.error('Failed to copy');
		}
	}



	// ── Helpers ──────────────────────────────────────────────────────────
	function getKeyStatus(key: ApiKey): 'active' | 'revoked' | 'expired' {
		if (key.is_revoked) return 'revoked';
		if (key.expires_at && new Date(key.expires_at) < new Date()) return 'expired';
		return 'active';
	}

	function getStatusVariant(status: 'active' | 'revoked' | 'expired'): 'default' | 'destructive' | 'secondary' {
		if (status === 'active') return 'default';
		if (status === 'revoked') return 'destructive';
		return 'secondary';
	}

	function getStatusLabel(status: 'active' | 'revoked' | 'expired'): string {
		if (status === 'active') return 'Active';
		if (status === 'revoked') return 'Revoked';
		return 'Expired';
	}

	function formatPermissions(perms: string[]): string {
		if (!perms || perms.length === 0) return 'None';
		if (perms.includes('*') || perms.includes('full_access')) return 'Full Access';
		return perms.join(', ');
	}

	function categoryColor(cat: string): 'default' | 'secondary' | 'outline' | 'destructive' {
		switch (cat) {
			case 'read': return 'secondary';
			case 'deploy': return 'default';
			case 'infra': return 'outline';
			case 'wordpress': return 'destructive';
			default: return 'secondary';
		}
	}

	// ── Load data ────────────────────────────────────────────────────────
	async function loadKeys() {
		loading = true;
		try {
			keys = await apiKeysApi.list();
		} catch (err) {
			toast.error('Failed to load API keys', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	onMount(async () => {
		await Promise.all([loadKeys(), loadPanelUrls()]);
	});

	// ── Create ───────────────────────────────────────────────────────────
	function openCreateDialog() {
		createForm = { name: '', fullAccess: true, scope: 'read', expires_at: '' };
		createdKey = null;
		copiedKey = false;
		createOpen = true;
	}

	async function handleCreate() {
		if (!createForm.name.trim()) {
			toast.error('Please provide a name for the API key');
			return;
		}

		createLoading = true;
		try {
			const payload: { name: string; permissions?: string[]; expires_at?: string } = {
				name: createForm.name.trim()
			};
			// Always send the scopes: the server refuses a key without them.
			payload.permissions = createForm.fullAccess ? ['*'] : [createForm.scope];
			if (createForm.expires_at) {
				payload.expires_at = new Date(createForm.expires_at).toISOString();
			}

			createdKey = await apiKeysApi.create(payload);
			toast.success('API key created successfully');
			await loadKeys();
		} catch (err) {
			toast.error('Failed to create API key', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			createLoading = false;
		}
	}

	async function copyKey() {
		if (!createdKey) return;
		try {
			await navigator.clipboard.writeText(createdKey.raw_key);
			copiedKey = true;
			toast.success('API key copied to clipboard');
			setTimeout(() => { copiedKey = false; }, 2000);
		} catch {
			toast.error('Failed to copy to clipboard');
		}
	}

	// ── Edit ─────────────────────────────────────────────────────────────
	function openEditDialog(key: ApiKey) {
		editTarget = key;
		editForm = {
			name: key.name,
			expires_at: key.expires_at ? key.expires_at.split('T')[0] : ''
		};
		editOpen = true;
	}

	async function handleEdit() {
		if (!editTarget || !editForm.name.trim()) {
			toast.error('Please provide a name');
			return;
		}

		editLoading = true;
		try {
			const payload: { name?: string; expires_at?: string } = {};
			if (editForm.name.trim() !== editTarget.name) {
				payload.name = editForm.name.trim();
			}
			if (editForm.expires_at) {
				payload.expires_at = new Date(editForm.expires_at).toISOString();
			}

			await apiKeysApi.update(editTarget.id, payload);
			toast.success('API key updated');
			editOpen = false;
			editTarget = null;
			await loadKeys();
		} catch (err) {
			toast.error('Failed to update API key', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			editLoading = false;
		}
	}

	// ── Revoke ───────────────────────────────────────────────────────────
	function confirmRevoke(key: ApiKey) {
		revokeTarget = key;
		revokeOpen = true;
	}

	async function handleRevoke() {
		if (!revokeTarget) return;
		try {
			await apiKeysApi.revoke(revokeTarget.id);
			toast.success(`API key "${revokeTarget.name}" revoked`);
			revokeTarget = null;
			revokeOpen = false;
			await loadKeys();
		} catch (err) {
			toast.error('Failed to revoke API key', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}

	// ── Delete ───────────────────────────────────────────────────────────
	function confirmDelete(key: ApiKey) {
		deleteTarget = key;
		deleteOpen = true;
	}

	async function handleDelete() {
		if (!deleteTarget) return;
		try {
			await apiKeysApi.delete(deleteTarget.id);
			toast.success(`API key "${deleteTarget.name}" deleted`);
			deleteTarget = null;
			deleteOpen = false;
			await loadKeys();
		} catch (err) {
			toast.error('Failed to delete API key', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		}
	}
</script>

<svelte:head>
	<title>MCP API Keys - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="MCP API Keys"
		description="Connect AI tools like Claude.ai, Claude Desktop, Cursor, and Claude Code to deploy and manage your hosting via the Model Context Protocol."
	/>

	<!-- Connection Config Card -->
	<Card.Root>
		<Card.Header>
			<Card.Title class="flex items-center gap-2">
				<Plug class="h-5 w-5" />
				Connection Config
			</Card.Title>
			<Card.Description>
				Claude.ai and Claude Desktop connect by signing in (see below). For Claude Code, Cursor and other tools, create an API key below and use it in place of the placeholder. {#if activeKeys.length > 0}The snippets show your first active key's prefix; paste the full key you saved when you created it.{/if}
			</Card.Description>
		</Card.Header>
		<Card.Content>
			<!-- Config format toggle -->
			<div class="mb-4 flex gap-1 rounded-lg bg-muted p-1 w-fit">
				<button
					class="rounded-md px-3 py-1.5 text-sm font-medium transition-colors {configFormat === 'claude' ? 'bg-background shadow-sm' : 'text-muted-foreground hover:text-foreground'}"
					onclick={() => (configFormat = 'claude')}
				>
					Cursor JSON
				</button>
				<button
					class="rounded-md px-3 py-1.5 text-sm font-medium transition-colors {configFormat === 'openclaw' ? 'bg-background shadow-sm' : 'text-muted-foreground hover:text-foreground'}"
					onclick={() => (configFormat = 'openclaw')}
				>
					OpenClaw YAML
				</button>
			</div>

			{#if configFormat === 'claude'}
				<div class="relative">
					<pre class="rounded-lg bg-muted p-4 text-sm overflow-x-auto">{getMcpConfig()}</pre>
					<Button
						variant="outline"
						size="sm"
						class="absolute right-2 top-2"
						onclick={copyConfig}
					>
						{#if copied}
							<Check class="mr-1 h-3 w-3" /> Copied
						{:else}
							<Copy class="mr-1 h-3 w-3" /> Copy
						{/if}
					</Button>
				</div>
			{:else}
				<div class="relative">
					<pre class="rounded-lg bg-muted p-4 text-sm overflow-x-auto">{getOpenClawConfig()}</pre>
					<Button
						variant="outline"
						size="sm"
						class="absolute right-2 top-2"
						onclick={copyOpenClawConfig}
					>
						{#if copiedOpenClaw}
							<Check class="mr-1 h-3 w-3" /> Copied
						{:else}
							<Copy class="mr-1 h-3 w-3" /> Copy
						{/if}
					</Button>
				</div>

				<!-- OpenClaw setup instructions -->
				<div class="mt-4 rounded-lg border border-purple-300/50 bg-purple-50 p-4 dark:border-purple-700/50 dark:bg-purple-950">
					<h5 class="font-medium text-purple-900 dark:text-purple-200">OpenClaw Setup</h5>
					<ol class="mt-2 space-y-1 text-sm text-muted-foreground list-decimal list-inside">
						<li>Install OpenClaw: <code class="rounded bg-muted px-1 py-0.5 text-xs">npm install -g @openclaw/cli</code></li>
						<li>Paste the YAML config above into <code class="rounded bg-muted px-1 py-0.5 text-xs">~/.openclaw/openclaw.yaml</code></li>
						<li>Install the Amira skill: <code class="rounded bg-muted px-1 py-0.5 text-xs">openclaw plugins install @amira/openclaw-skill</code></li>
						<li>Pair your messaging app (WhatsApp, Telegram, Discord, etc.)</li>
						<li>Send a message like "deploy my site to example.com" and your server is managed via chat!</li>
					</ol>
				</div>
			{/if}

			<div class="mt-6 space-y-4">
				<h4 class="text-sm font-semibold">Setup Instructions</h4>

				<!-- Claude.ai, Claude Desktop & mobile (Connectors — OAuth) -->
				<div class="rounded-lg border border-green-300/50 bg-green-50 p-4 dark:border-green-700/50 dark:bg-green-950">
					<div class="flex items-start gap-3">
						<Badge variant="outline" class="mt-0.5 shrink-0 border-green-600 text-green-700 dark:text-green-400">OAuth</Badge>
						<div>
							<h5 class="font-medium">Claude.ai, Claude Desktop & Mobile</h5>
							<p class="mt-1 text-sm text-muted-foreground">
								Add the panel as a custom connector and sign in with your panel login (OAuth) &mdash; no API key needed.
							</p>
							<ol class="mt-2 space-y-1 text-sm text-muted-foreground list-decimal list-inside">
								<li>In <strong>claude.ai</strong> or the <strong>Claude Desktop</strong> app, open Settings &rarr; <strong>Connectors</strong></li>
								<li>Click <strong>"Add custom connector"</strong></li>
								<li>Enter name: <code class="rounded bg-muted px-1 py-0.5 text-xs">Amira Solo</code></li>
								<li>
									Enter URL (port 443 only):
									<span class="inline-flex items-center gap-1">
										<code class="rounded bg-muted px-1 py-0.5 text-xs font-semibold">{connectorUrl || '...'}</code>
										<button
											type="button"
											class="inline-flex h-5 w-5 items-center justify-center rounded hover:bg-muted"
											onclick={async () => { try { await navigator.clipboard.writeText(connectorUrl); toast.success('URL copied!'); } catch { toast.error('Failed to copy'); } }}
											title="Copy URL"
										>
											<Copy class="h-3 w-3" />
										</button>
									</span>
								</li>
								<li>Click Add &mdash; log in with your Amira Solo credentials when prompted</li>
								<li>Authorize the connection &mdash; MCP tools available in all conversations</li>
							</ol>
							<div class="mt-3 rounded border border-amber-300/50 bg-amber-50 px-3 py-2 dark:border-amber-700/50 dark:bg-amber-900/30">
								<p class="text-xs text-amber-700 dark:text-amber-400">
									<strong>Important:</strong> Connectors only support standard HTTPS (port 443).
									Do not use the panel port URL (e.g. :3080) &mdash; it will fail with "Couldn't reach the MCP server".
									Your server must serve the panel on port 443 (its web server, MiraServe or Nginx, does this) for connectors to work.
									Cloudflare's proxy (orange cloud) and a Cloudflare Tunnel both work, as long as the panel is reached on port 443.
								</p>
							</div>
						</div>
					</div>
				</div>

				<!-- Claude Code, Cursor & other clients (API key) -->
				<p class="text-xs font-medium text-muted-foreground uppercase tracking-wide">Claude Code, Cursor & other tools (API key)</p>
				<div class="rounded-lg border p-4">
					<h5 class="font-medium">Claude Code</h5>
					<p class="mt-1 text-sm text-muted-foreground">
						Run this in a terminal, with your full API key in place of the placeholder:
					</p>
					<div class="relative mt-2">
						<pre class="rounded-lg bg-muted p-3 pr-20 text-xs overflow-x-auto">{getClaudeCodeCmd()}</pre>
						<Button variant="outline" size="sm" class="absolute right-2 top-2" onclick={() => copyText(getClaudeCodeCmd(), 'Command copied')}>
							<Copy class="mr-1 h-3 w-3" /> Copy
						</Button>
					</div>
					<p class="mt-3 text-sm text-muted-foreground">
						To sign in with your panel login instead of a key, add it without the header, then run
						<code class="text-xs">/mcp</code> in Claude Code and choose <strong>Authenticate</strong>:
					</p>
					<div class="relative mt-2">
						<pre class="rounded-lg bg-muted p-3 pr-20 text-xs overflow-x-auto">{getClaudeCodeOAuthCmd()}</pre>
						<Button variant="outline" size="sm" class="absolute right-2 top-2" onclick={() => copyText(getClaudeCodeOAuthCmd(), 'Command copied')}>
							<Copy class="mr-1 h-3 w-3" /> Copy
						</Button>
					</div>
					<p class="mt-3 text-sm text-muted-foreground">
						To share it with everyone on a project, put this in <code class="text-xs">.mcp.json</code> at the project root instead:
					</p>
					<div class="relative mt-2">
						<pre class="rounded-lg bg-muted p-3 pr-20 text-xs overflow-x-auto">{getClaudeProjectJson()}</pre>
						<Button variant="outline" size="sm" class="absolute right-2 top-2" onclick={() => copyText(getClaudeProjectJson(), 'JSON copied')}>
							<Copy class="mr-1 h-3 w-3" /> Copy
						</Button>
					</div>
				</div>
				<div class="grid gap-3 md:grid-cols-2">
					<div class="rounded-lg border p-4">
						<h5 class="font-medium">Cursor</h5>
						<p class="mt-1 text-sm text-muted-foreground">
							Paste the Cursor JSON above into <code class="text-xs">~/.cursor/mcp.json</code>, or
							<code class="text-xs">.cursor/mcp.json</code> in a project. Other clients that take a URL and
							headers use the same values.
						</p>
					</div>
					<div class="rounded-lg border border-purple-300/50 p-4">
						<h5 class="font-medium">OpenClaw</h5>
						<p class="mt-1 text-sm text-muted-foreground">
							Manage from WhatsApp, Telegram, Discord &mdash; switch to OpenClaw YAML tab above
						</p>
					</div>
				</div>
				<p class="text-xs text-muted-foreground">
					API keys are sent only as <code class="text-xs">Authorization: Bearer &lt;key&gt;</code>.
				</p>
				<div class="rounded-lg border border-blue-200 bg-blue-50 p-4 dark:border-blue-800 dark:bg-blue-950">
					<p class="text-sm">
						<strong>How it works:</strong> After connecting, tell your AI assistant
						"deploy a website to example.com" &mdash; it will call the MCP tools to create the
						domain, write files, configure SSL, and get the site live automatically.
					</p>
				</div>
			</div>
		</Card.Content>
	</Card.Root>

	<!-- API Keys Card -->
	<Card.Root>
		<Card.Header>
			<div class="flex items-center justify-between">
				<div>
					<Card.Title class="flex items-center gap-2">
						<Key class="h-5 w-5" />
						API Keys
					</Card.Title>
					<Card.Description>
						Create and manage API keys for MCP authentication.
					</Card.Description>
				</div>
				<Button onclick={openCreateDialog}>
					<Plus class="mr-2 h-4 w-4" />
					Create API Key
				</Button>
			</div>
		</Card.Header>
		<Card.Content>
			{#if loading}
				<div class="space-y-3">
					{#each Array(3) as _, i (i)}
						<Skeleton class="h-12 w-full" />
					{/each}
				</div>
			{:else if keys.length === 0}
				<div class="flex flex-col items-center justify-center py-12 text-center">
					<Key class="h-12 w-12 text-muted-foreground mb-4" />
					<h3 class="text-lg font-semibold">No API keys yet</h3>
					<p class="mt-1 text-sm text-muted-foreground">
						Create an API key to authenticate MCP connections from your AI tools.
					</p>
					<Button class="mt-4" onclick={openCreateDialog}>
						<Plus class="mr-2 h-4 w-4" />
						Create API Key
					</Button>
				</div>
			{:else}
				<div class="rounded-md border overflow-x-auto">
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Name</Table.Head>
								<Table.Head>Key Prefix</Table.Head>
								<Table.Head>Status</Table.Head>
								<Table.Head>Last Used</Table.Head>
								<Table.Head>Created</Table.Head>
								<Table.Head class="w-[50px]"></Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each keys as key (key.id)}
								{@const status = getKeyStatus(key)}
								<Table.Row class={status !== 'active' ? 'opacity-60' : ''}>
									<Table.Cell>
										<div class={status === 'revoked' ? 'line-through' : ''}>
											<span class="font-medium">{key.name}</span>
										</div>
									</Table.Cell>
									<Table.Cell>
										<code class="rounded bg-muted px-1.5 py-0.5 text-xs font-mono">
											{key.key_prefix}...
										</code>
									</Table.Cell>
									<Table.Cell>
										<Badge variant={getStatusVariant(status)}>
											{getStatusLabel(status)}
										</Badge>
									</Table.Cell>
									<Table.Cell>
										{#if key.last_used_at}
											<div>
												<div class="text-sm">{relativeTime(key.last_used_at)}</div>
												{#if key.last_used_ip}
													<div class="text-xs text-muted-foreground">{key.last_used_ip}</div>
												{/if}
											</div>
										{:else}
											<span class="text-muted-foreground">Never</span>
										{/if}
									</Table.Cell>
									<Table.Cell>
										{relativeTime(key.created_at)}
									</Table.Cell>
									<Table.Cell>
										<DropdownMenu.Root>
											<DropdownMenu.Trigger>
												{#snippet child({ props })}
													<Button variant="ghost" size="icon" class="h-8 w-8" {...props}>
														<MoreHorizontal class="h-4 w-4" />
														<span class="sr-only">Open menu</span>
													</Button>
												{/snippet}
											</DropdownMenu.Trigger>
											<DropdownMenu.Content align="end">
												<DropdownMenu.Item
													onclick={() => openEditDialog(key)}
													disabled={status === 'revoked'}
												>
													<Pencil class="mr-2 h-4 w-4" />
													Edit
												</DropdownMenu.Item>
												{#if status === 'active'}
													<DropdownMenu.Item onclick={() => confirmRevoke(key)}>
														<ShieldOff class="mr-2 h-4 w-4" />
														Revoke
													</DropdownMenu.Item>
												{/if}
												<DropdownMenu.Separator />
												<DropdownMenu.Item
													variant="destructive"
													onclick={() => confirmDelete(key)}
												>
													<Trash2 class="mr-2 h-4 w-4" />
													Delete
												</DropdownMenu.Item>
											</DropdownMenu.Content>
										</DropdownMenu.Root>
									</Table.Cell>
								</Table.Row>
							{/each}
						</Table.Body>
					</Table.Root>
				</div>
				<p class="mt-2 text-center text-sm text-muted-foreground">
					{keys.length} API key{keys.length === 1 ? '' : 's'}
				</p>
			{/if}
		</Card.Content>
	</Card.Root>

	<!-- Available Tools (collapsible) -->
	<Collapsible.Collapsible>
		<Card.Root>
			<Collapsible.CollapsibleTrigger class="w-full">
				<Card.Header>
					<div class="flex items-center justify-between">
						<div class="text-left">
							<Card.Title>Available MCP Tools ({MCP_TOOLS.length})</Card.Title>
							<Card.Description>
								Tools available to connected AI assistants.
							</Card.Description>
						</div>
						<ChevronDown class="h-5 w-5 text-muted-foreground transition-transform duration-200" />
					</div>
				</Card.Header>
			</Collapsible.CollapsibleTrigger>
			<Collapsible.CollapsibleContent>
				<Card.Content>
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Tool</Table.Head>
								<Table.Head>Description</Table.Head>
								<Table.Head>Category</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each MCP_TOOLS as tool (tool.name)}
								<Table.Row>
									<Table.Cell class="font-mono text-sm">{tool.name}</Table.Cell>
									<Table.Cell>{tool.description}</Table.Cell>
									<Table.Cell>
										<Badge variant={categoryColor(tool.category)}>
											{tool.category}
										</Badge>
									</Table.Cell>
								</Table.Row>
							{/each}
						</Table.Body>
					</Table.Root>
				</Card.Content>
			</Collapsible.CollapsibleContent>
		</Card.Root>
	</Collapsible.Collapsible>
</div>

<!-- Create API Key Dialog -->
<Dialog.Root bind:open={createOpen}>
	<Dialog.Content class="sm:max-w-lg">
		<Dialog.Header>
			<Dialog.Title>
				{#if createdKey}
					API Key Created
				{:else}
					Create API Key
				{/if}
			</Dialog.Title>
			<Dialog.Description>
				{#if createdKey}
					Your new API key has been created. Copy it now -- it will not be shown again.
				{:else}
					Create a new API key for MCP or third-party integration.
				{/if}
			</Dialog.Description>
		</Dialog.Header>

		{#if createdKey}
			<div class="space-y-4 py-4">
				<div class="rounded-lg border border-yellow-500/50 bg-yellow-500/10 p-4">
					<div class="flex items-start gap-3">
						<AlertTriangle class="mt-0.5 h-5 w-5 flex-shrink-0 text-yellow-500" />
						<div class="space-y-2 flex-1 min-w-0">
							<p class="text-sm font-medium text-yellow-600 dark:text-yellow-400">
								Save this key now. It will not be displayed again.
							</p>
							<div class="flex items-center gap-2">
								<code
									class="flex-1 min-w-0 break-all rounded bg-muted px-3 py-2 text-sm font-mono select-all"
								>
									{createdKey.raw_key}
								</code>
								<Button
									variant="outline"
									size="icon"
									class="flex-shrink-0"
									onclick={copyKey}
								>
									{#if copiedKey}
										<Check class="h-4 w-4 text-green-500" />
									{:else}
										<Copy class="h-4 w-4" />
									{/if}
									<span class="sr-only">Copy API key</span>
								</Button>
							</div>
						</div>
					</div>
				</div>

				<div class="grid gap-2 text-sm">
					<div class="flex justify-between">
						<span class="text-muted-foreground">Name</span>
						<span class="font-medium">{createdKey.name}</span>
					</div>
					<div class="flex justify-between">
						<span class="text-muted-foreground">Prefix</span>
						<code class="rounded bg-muted px-1.5 py-0.5 text-xs font-mono">{createdKey.key_prefix}...</code>
					</div>
					<div class="flex justify-between">
						<span class="text-muted-foreground">Permissions</span>
						<span>{formatPermissions(createdKey.permissions)}</span>
					</div>
					{#if createdKey.expires_at}
						<div class="flex justify-between">
							<span class="text-muted-foreground">Expires</span>
							<span>{new Date(createdKey.expires_at).toLocaleDateString()}</span>
						</div>
					{/if}
				</div>
			</div>

			<Dialog.Footer>
				<Button onclick={() => (createOpen = false)}>Done</Button>
			</Dialog.Footer>
		{:else}
			<div class="grid gap-4 py-4">
				<div class="grid gap-2">
					<Label for="key-name">Key Name</Label>
					<Input
						id="key-name"
						placeholder="e.g., Claude Desktop MCP"
						bind:value={createForm.name}
						required
					/>
					<p class="text-xs text-muted-foreground">
						A descriptive name to identify this key's purpose.
					</p>
				</div>

				<div class="flex items-center justify-between rounded-lg border p-3">
					<div class="space-y-0.5">
						<Label for="full-access" class="text-sm font-medium">Full Access</Label>
						<p class="text-xs text-muted-foreground">
							Grant this key full access to all API endpoints.
						</p>
					</div>
					<Switch id="full-access" bind:checked={createForm.fullAccess} />
				</div>

				{#if !createForm.fullAccess}
					<div class="grid gap-2">
						<Label for="key-scope">Access level</Label>
						<Select.Root type="single" bind:value={createForm.scope}>
							<Select.Trigger id="key-scope" class="w-full">{SCOPES[createForm.scope]}</Select.Trigger>
							<Select.Content>
								{#each Object.entries(SCOPES) as [value, label] (value)}
									<Select.Item {value}>{label}</Select.Item>
								{/each}
							</Select.Content>
						</Select.Root>
					</div>
				{/if}

				<div class="grid gap-2">
					<Label for="key-expires">Expiry Date (optional)</Label>
					<Input
						id="key-expires"
						type="date"
						bind:value={createForm.expires_at}
					/>
					<p class="text-xs text-muted-foreground">
						Leave empty for a key that never expires.
					</p>
				</div>
			</div>

			<Dialog.Footer>
				<Button variant="outline" onclick={() => (createOpen = false)}>Cancel</Button>
				<Button onclick={handleCreate} disabled={createLoading}>
					{#if createLoading}
						<Loader2 class="mr-2 h-4 w-4 animate-spin" />
					{/if}
					Create Key
				</Button>
			</Dialog.Footer>
		{/if}
	</Dialog.Content>
</Dialog.Root>

<!-- Edit API Key Dialog -->
<Dialog.Root bind:open={editOpen}>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>Edit API Key</Dialog.Title>
			<Dialog.Description>
				Update the name or expiry date for this API key.
			</Dialog.Description>
		</Dialog.Header>

		<div class="grid gap-4 py-4">
			<div class="grid gap-2">
				<Label for="edit-name">Key Name</Label>
				<Input
					id="edit-name"
					placeholder="e.g., Claude Desktop MCP"
					bind:value={editForm.name}
					required
				/>
			</div>

			<div class="grid gap-2">
				<Label for="edit-expires">Expiry Date (optional)</Label>
				<Input
					id="edit-expires"
					type="date"
					bind:value={editForm.expires_at}
				/>
				<p class="text-xs text-muted-foreground">
					Leave empty for a key that never expires.
				</p>
			</div>
		</div>

		<Dialog.Footer>
			<Button variant="outline" onclick={() => (editOpen = false)}>Cancel</Button>
			<Button onclick={handleEdit} disabled={editLoading}>
				{#if editLoading}
					<Loader2 class="mr-2 h-4 w-4 animate-spin" />
				{/if}
				Save Changes
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Revoke Confirmation -->
<ConfirmDialog
	bind:open={revokeOpen}
	title="Revoke API Key"
	description="Are you sure you want to revoke the API key &quot;{revokeTarget?.name}&quot;? Any integrations using this key will immediately stop working. This cannot be undone."
	confirmLabel="Revoke Key"
	onConfirm={handleRevoke}
/>

<!-- Delete Confirmation -->
<ConfirmDialog
	bind:open={deleteOpen}
	title="Delete API Key"
	description="Are you sure you want to permanently delete the API key &quot;{deleteTarget?.name}&quot;? This action cannot be undone."
	confirmLabel="Delete Key"
	onConfirm={handleDelete}
/>
