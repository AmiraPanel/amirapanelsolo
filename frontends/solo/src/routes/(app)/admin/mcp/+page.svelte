<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { mcpApi } from '$lib/api/mcp';
	import type { McpDeployLog, McpStats, McpSessionsResponse } from '$lib/types/mcp';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';
	import * as Tabs from '$lib/components/ui/tabs';
	import { Badge } from '$lib/components/ui/badge';
	import { Button } from '$lib/components/ui/button';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Select from '$lib/components/ui/select';
	import {
		Plug,
		Copy,
		Check,
		BarChart3,
		Zap,
		EyeOff,
		RefreshCw,
		Trash2,
		Radio
	} from '@lucide/svelte';

	let loading = $state(true);
	let logs = $state<McpDeployLog[]>([]);
	let stats = $state<McpStats | null>(null);
	let sessions = $state<McpSessionsResponse | null>(null);
	let revokingAccount = $state<string | null>(null);
	let toolFilter = $state('all');
	let statusFilter = $state('all');
	let copied = $state(false);

	// The real list from the server (it depends on the license: Community
	// or Full); the hand-written list here said 43 tools.
	let MCP_TOOLS = $state<{ name: string; description: string }[]>([]);
	async function loadTools() {
		try {
			MCP_TOOLS = (await mcpApi.listTools()).sort((x, y) => x.name.localeCompare(y.name));
		} catch {
			MCP_TOOLS = [];
		}
	}

	let configFormat = $state<'claude' | 'openclaw'>('claude');
	let copiedOpenClaw = $state(false);
	let mcpUrl = $state('');
	let connectorUrl = $state('');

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
		// Fallback: use window.location for Desktop/CLI URL, portless for connector.
		const origin = typeof window !== 'undefined' ? window.location.origin : '';
		const host = typeof window !== 'undefined' ? window.location.hostname : '';
		mcpUrl = `${origin}/api/v1/mcp`;
		connectorUrl = host ? `https://${host}/api/v1/mcp` : mcpUrl;
	}

	function getMcpConfig() {
		return JSON.stringify(
			{
				mcpServers: {
					'amira-panel': {
						url: mcpUrl || '/api/v1/mcp',
						headers: {
							Authorization: 'Bearer amira_key_YOUR_API_KEY_HERE'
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
		const keyPlaceholder = 'amira_key_YOUR_API_KEY_HERE';
		return `claude mcp add --transport http amira ${mcpUrl || '/api/v1/mcp'} \\\n  --header "Authorization: Bearer ${keyPlaceholder}"`;
	}

	function getClaudeCodeOAuthCmd(): string {
		return `claude mcp add --transport http amira ${connectorUrl || mcpUrl || '/api/v1/mcp'}`;
	}

	function getClaudeProjectJson(): string {
		const keyPlaceholder = 'amira_key_YOUR_API_KEY_HERE';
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

	function getBaseUrl(fullUrl: string): string {
		try { return new URL(fullUrl).origin; }
		catch {
			const idx = fullUrl.indexOf('/api/v1/mcp');
			return idx > 0 ? fullUrl.substring(0, idx) : fullUrl;
		}
	}

	function getOpenClawConfig(): string {
		const url = mcpUrl || '/api/v1/mcp';
		const base = getBaseUrl(url);
		return `# ~/.openclaw/openclaw.yaml
mcp:
  servers:
    amira:
      url: "${url}"
      headers:
        Authorization: "Bearer amira_key_YOUR_API_KEY_HERE"

plugins:
  "@amira/openclaw-skill":
    amiraUrl: "${base}"
    apiKey: "amira_key_YOUR_API_KEY_HERE"`;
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

	async function loadData() {
		loading = true;
		try {
			const params: Record<string, unknown> = { limit: 50 };
			if (toolFilter !== 'all') params.tool_name = toolFilter;
			if (statusFilter !== 'all') params.success = statusFilter === 'success';
			[logs, stats, sessions] = await Promise.all([
				mcpApi.listLogs(params as Parameters<typeof mcpApi.listLogs>[0]),
				mcpApi.getStats(),
				mcpApi.listSessions()
			]);
		} catch (err) {
			toast.error('Failed to load MCP data', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			loading = false;
		}
	}

	onMount(async () => {
		await Promise.all([loadData(), loadPanelUrls(), loadTools()]);
	});

	function formatDate(iso: string): string {
		return new Date(iso).toLocaleString();
	}

	function formatDuration(ms: number | null): string {
		if (ms === null) return '-';
		if (ms < 1000) return `${ms}ms`;
		return `${(ms / 1000).toFixed(1)}s`;
	}

	function formatAge(seconds: number): string {
		if (seconds < 60) return `${seconds}s`;
		const h = Math.floor(seconds / 3600);
		const m = Math.floor((seconds % 3600) / 60);
		if (h > 0) return `${h}h ${m}m`;
		return `${m}m`;
	}

	async function revokeAccountSessions(accountId: string, username: string) {
		if (!confirm(`Revoke all MCP sessions for "${username}"?`)) return;
		revokingAccount = accountId;
		try {
			const result = await mcpApi.revokeAccountSessions(accountId);
			toast.success(`Revoked ${result.removed} session(s) for ${username}`);
			await loadData();
		} catch (err) {
			toast.error('Failed to revoke sessions', {
				description: err instanceof Error ? err.message : 'Unknown error'
			});
		} finally {
			revokingAccount = null;
		}
	}
</script>

<svelte:head>
	<title>MCP / AI Deploy - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="MCP / AI Deploy"
		description="AI-powered website deployment via Model Context Protocol. Any AI tool (Claude, Cursor, ChatGPT) can deploy sites to your panel."
	>
		{#snippet actions()}
			<Button variant="outline" size="sm" onclick={() => loadData()}>
				<RefreshCw class="mr-2 h-4 w-4" />
				Refresh
			</Button>
		{/snippet}
	</PageHeader>

	<!-- Stats Cards -->
	{#if stats}
		<div class="grid gap-4 md:grid-cols-5">
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Total Calls</Card.Title>
					<Zap class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold">{stats.total_calls}</div>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Successful</Card.Title>
					<Check class="h-4 w-4 text-green-500" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold text-green-600">{stats.successful_calls}</div>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Failed</Card.Title>
					<EyeOff class="h-4 w-4 text-red-500" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold text-red-600">{stats.failed_calls}</div>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Connected AI clients</Card.Title>
					<BarChart3 class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold">{stats.unique_accounts}</div>
				</Card.Content>
			</Card.Root>
			<Card.Root>
				<Card.Header class="flex flex-row items-center justify-between space-y-0 pb-2">
					<Card.Title class="text-sm font-medium">Active Sessions</Card.Title>
					<Radio class="h-4 w-4 text-muted-foreground" />
				</Card.Header>
				<Card.Content>
					<div class="text-2xl font-bold">
						{sessions?.total ?? 0}
						<span class="text-sm font-normal text-muted-foreground">of {sessions?.max_per_account ?? 10} allowed at once</span>
					</div>
				</Card.Content>
			</Card.Root>
		</div>
	{/if}

	<Tabs.Root value="guide">
		<Tabs.List>
			<Tabs.Trigger value="guide">Connection Guide</Tabs.Trigger>
			<Tabs.Trigger value="tools">Available Tools ({MCP_TOOLS.length})</Tabs.Trigger>
			<Tabs.Trigger value="history">Deploy History</Tabs.Trigger>
			<Tabs.Trigger value="sessions">Active Sessions ({sessions?.total ?? 0})</Tabs.Trigger>
		</Tabs.List>

		<!-- Connection Guide Tab -->
		<Tabs.Content value="guide">
			<Card.Root>
				<Card.Header>
					<Card.Title>Connect Your AI Tool</Card.Title>
					<Card.Description>
						Claude.ai and Claude Desktop connect by signing in (see below). For Claude Code, Cursor and other tools, replace the API key placeholder with your
						own from the <a href="/mcp" class="text-primary underline">MCP API keys</a> page.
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
								<div class="min-w-0 [overflow-wrap:anywhere]">
									<h5 class="font-medium">Claude.ai, Claude Desktop & Mobile</h5>
									<p class="mt-1 text-sm text-muted-foreground">
										Add the panel as a custom connector and sign in with your panel login (OAuth) &mdash; no API key needed.
									</p>
									<ol class="mt-2 space-y-1 text-sm text-muted-foreground list-decimal list-inside">
										<li>In <strong>claude.ai</strong> or the <strong>Claude Desktop</strong> app, open Settings &rarr; <strong>Connectors</strong></li>
										<li>Click <strong>"Add custom connector"</strong></li>
										<li>Enter name: <code class="rounded bg-muted px-1 py-0.5 text-xs">Amira Solo</code></li>
										<li>
											Enter URL:
											<span class="inline-flex items-center gap-1">
												<code class="rounded bg-muted px-1 py-0.5 text-xs">{connectorUrl || '...'}</code>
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
		</Tabs.Content>

		<!-- Available Tools Tab -->
		<Tabs.Content value="tools">
			<Card.Root>
				<Card.Header>
					<Card.Title>MCP Tools Reference</Card.Title>
					<Card.Description>
						The tools a connected AI assistant can use on this server ({MCP_TOOLS.length}).
					</Card.Description>
				</Card.Header>
				<Card.Content>
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Tool</Table.Head>
								<Table.Head>Description</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each MCP_TOOLS as tool (tool.name)}
								<Table.Row>
									<Table.Cell class="font-mono text-sm">{tool.name}</Table.Cell>
									<Table.Cell class="whitespace-normal">{tool.description}</Table.Cell>
								</Table.Row>
							{/each}
						</Table.Body>
					</Table.Root>
				</Card.Content>
			</Card.Root>
		</Tabs.Content>

		<!-- Deploy History Tab -->
		<Tabs.Content value="history">
			<Card.Root>
				<Card.Header>
					<div class="flex items-center justify-between">
						<div>
							<Card.Title>Deploy History</Card.Title>
							<Card.Description>Recent MCP tool calls across all users.</Card.Description>
						</div>
						<div class="flex items-center gap-2">
							<Select.Root
								type="single"
								bind:value={toolFilter}
								onValueChange={() => loadData()}
							>
								<Select.Trigger class="w-[180px]">
									{toolFilter === 'all' ? 'All Tools' : toolFilter}
								</Select.Trigger>
								<Select.Content>
									<Select.Item value="all">All Tools</Select.Item>
									{#each MCP_TOOLS as tool (tool.name)}
										<Select.Item value={tool.name}>{tool.name}</Select.Item>
									{/each}
								</Select.Content>
							</Select.Root>
							<Select.Root
								type="single"
								bind:value={statusFilter}
								onValueChange={() => loadData()}
							>
								<Select.Trigger class="w-[140px]">
									{statusFilter === 'all' ? 'All Status' : statusFilter}
								</Select.Trigger>
								<Select.Content>
									<Select.Item value="all">All Status</Select.Item>
									<Select.Item value="success">Success</Select.Item>
									<Select.Item value="failed">Failed</Select.Item>
								</Select.Content>
							</Select.Root>
						</div>
					</div>
				</Card.Header>
				<Card.Content>
					{#if loading}
						<div class="space-y-3">
							{#each Array(5) as _, i (i)}
								<Skeleton class="h-12 w-full" />
							{/each}
						</div>
					{:else if logs.length === 0}
						<div class="flex flex-col items-center justify-center py-12 text-center">
							<Plug class="h-12 w-12 text-muted-foreground mb-4" />
							<h3 class="text-lg font-semibold">No MCP calls yet</h3>
							<p class="mt-1 text-sm text-muted-foreground">
								Connect an AI tool using the guide above to get started.
							</p>
						</div>
					{:else}
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Time</Table.Head>
									<Table.Head>Tool</Table.Head>
									<Table.Head>Domain</Table.Head>
									<Table.Head>Status</Table.Head>
									<Table.Head>Duration</Table.Head>
									<Table.Head>Error</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each logs as log (log.id)}
									<Table.Row>
										<Table.Cell class="text-sm text-muted-foreground whitespace-nowrap">
											{formatDate(log.created_at)}
										</Table.Cell>
										<Table.Cell class="font-mono text-sm">{log.tool_name}</Table.Cell>
										<Table.Cell>{log.domain || '-'}</Table.Cell>
										<Table.Cell>
											{#if log.success}
												<Badge variant="default" class="bg-green-600">Success</Badge>
											{:else}
												<Badge variant="destructive">Failed</Badge>
											{/if}
										</Table.Cell>
										<Table.Cell class="text-sm">
											{formatDuration(log.duration_ms)}
										</Table.Cell>
										<Table.Cell class="max-w-[300px] truncate text-sm text-red-500">
											{log.error_message || ''}
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					{/if}
				</Card.Content>
			</Card.Root>
		</Tabs.Content>

		<!-- Active Sessions Tab -->
		<Tabs.Content value="sessions">
			<Card.Root>
				<Card.Header>
					<div class="flex items-center justify-between">
						<div>
							<Card.Title>Active MCP Sessions</Card.Title>
							<Card.Description>
								In-memory sessions with 24h TTL. Max {sessions?.max_per_account ?? 10} per account.
							</Card.Description>
						</div>
					</div>
				</Card.Header>
				<Card.Content>
					{#if loading}
						<div class="space-y-3">
							{#each Array(3) as _, i (i)}
								<Skeleton class="h-12 w-full" />
							{/each}
						</div>
					{:else if !sessions || sessions.sessions.length === 0}
						<div class="flex flex-col items-center justify-center py-12 text-center">
							<Radio class="h-12 w-12 text-muted-foreground mb-4" />
							<h3 class="text-lg font-semibold">No active sessions</h3>
							<p class="mt-1 text-sm text-muted-foreground">
								MCP sessions are created when AI tools connect via the protocol.
							</p>
						</div>
					{:else}
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Username</Table.Head>
									<Table.Head>Session ID</Table.Head>
									<Table.Head>Created</Table.Head>
									<Table.Head>Age</Table.Head>
									<Table.Head>Expires In</Table.Head>
									<Table.Head class="text-right">Actions</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each sessions.sessions as session (session.session_id_masked)}
									<Table.Row>
										<Table.Cell class="font-medium">{session.username}</Table.Cell>
										<Table.Cell class="font-mono text-sm text-muted-foreground">
											{session.session_id_masked}
										</Table.Cell>
										<Table.Cell class="text-sm text-muted-foreground whitespace-nowrap">
											{formatDate(session.created_at_iso)}
										</Table.Cell>
										<Table.Cell class="text-sm">{formatAge(session.age_seconds)}</Table.Cell>
										<Table.Cell class="text-sm">{formatAge(session.expires_in_seconds)}</Table.Cell>
										<Table.Cell class="text-right">
											<Button
												variant="destructive"
												size="sm"
												disabled={revokingAccount === session.account_id}
												onclick={() => revokeAccountSessions(session.account_id, session.username)}
											>
												<Trash2 class="mr-1 h-3 w-3" />
												Revoke All
											</Button>
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					{/if}
				</Card.Content>
			</Card.Root>
		</Tabs.Content>
	</Tabs.Root>
</div>
