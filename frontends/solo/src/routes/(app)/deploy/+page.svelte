<script lang="ts">
	// One-step deploys for people who build with AI tools and have never used
	// Git: pick a site, drop a ZIP or the project folder, get a live link.
	// Port of Amira Pro's Deploy page; in every edition.
	// Backend: POST /api/v1/domains/{id}/deploy/upload (services::deploy_upload).
	import { onMount } from 'svelte';
	import { domainsApi } from '$lib/api/domains';
	import { uploadDeploy, zipFolder, shouldSkip, MAX_DEPLOY_BYTES, type DeployResult, type DeployType } from '$lib/api/deploy';
	import type { Domain } from '$lib/types';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Label } from '$lib/components/ui/label';
	import { Input } from '$lib/components/ui/input';
	import { Checkbox } from '$lib/components/ui/checkbox';
	import { Progress } from '$lib/components/ui/progress';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Alert from '$lib/components/ui/alert';
	import * as Select from '$lib/components/ui/select';
	import * as Tabs from '$lib/components/ui/tabs';
	import DeployHistory from '$lib/components/deploy/deploy-history.svelte';
	import CloudUpload from '@lucide/svelte/icons/cloud-upload';
	import FileArchive from '@lucide/svelte/icons/file-archive';
	import FolderUp from '@lucide/svelte/icons/folder-up';
	import ExternalLink from '@lucide/svelte/icons/external-link';
	import CircleCheck from '@lucide/svelte/icons/circle-check';
	import AlertCircle from '@lucide/svelte/icons/circle-alert';
	import Bot from '@lucide/svelte/icons/bot';
	import GitBranch from '@lucide/svelte/icons/git-branch';

	const TYPES: { value: DeployType; label: string; hint: string }[] = [
		{ value: 'auto', label: 'Detect automatically', hint: 'Recommended — works for most projects' },
		{ value: 'static', label: 'Static website', hint: 'HTML, CSS, JS — or a built dist/ folder' },
		{ value: 'static-build', label: 'Build with npm', hint: 'React, Vue, Vite, Astro… source code' },
		{ value: 'nodejs', label: 'Node.js app', hint: 'Express, Fastify, Next.js, Nuxt…' },
		{ value: 'python', label: 'Python app', hint: 'Flask, FastAPI, Django' },
		{ value: 'php', label: 'PHP site', hint: 'Plain PHP, or a Composer project (Laravel…)' }
	];
	const TYPE_LABEL: Record<string, string> = {
		static: 'Static website',
		'static-build': 'Built on the server',
		nodejs: 'Node.js app',
		python: 'Python app',
		php: 'PHP site'
	};

	let domains = $state<Domain[]>([]);
	let loading = $state(true);
	let domainId = $state('');
	let deployType = $state<DeployType>('auto');
	let clean = $state(false);
	// Advanced: how to start a Node/Python app when detection guesses wrong.
	let entryPoint = $state('');
	let showEntryPoint = $derived(deployType === 'auto' || deployType === 'nodejs' || deployType === 'python');

	// What will be uploaded: a ZIP/tar.gz file, or a folder (zipped here).
	let archive = $state<File | null>(null);
	let folderFiles = $state<File[]>([]);
	let folderName = $state('');
	let dragging = $state(false);

	let phase = $state<'idle' | 'zipping' | 'uploading' | 'deploying' | 'done' | 'error'>('idle');
	let progress = $state(0);
	let result = $state<DeployResult | null>(null);
	let error = $state('');
	let showLog = $state(false);
	let historyKey = $state(0);
	let tab = $state('upload');

	let domain = $derived(domains.find((d) => d.id === domainId));
	const origin = typeof window !== 'undefined' ? window.location.origin : '';
	let busy = $derived(phase === 'zipping' || phase === 'uploading' || phase === 'deploying');
	let folderKept = $derived(folderFiles.filter((f) => !shouldSkip(relPath(f))).length);
	let ready = $derived(!!domainId && (!!archive || folderFiles.length > 0) && !busy);
	let liveUrl = $derived(
		result?.deploy?.url ?? (domain ? `${domain.ssl_enabled ? 'https' : 'http'}://${domain.domain}/` : '')
	);
	let buildLog = $derived(result?.notes.find((n) => n.startsWith('Build log')) ?? '');
	let notes = $derived(result?.notes.filter((n) => !n.startsWith('Build log')) ?? []);

	function relPath(f: File): string {
		return (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name;
	}

	onMount(async () => {
		try {
			domains = (await domainsApi.listMine()).filter((d) => (d.status ?? 'active') === 'active');
			if (domains.length === 1) domainId = domains[0].id;
		} catch (e) {
			error = e instanceof Error ? e.message : 'Could not load your sites';
		} finally {
			loading = false;
		}
	});

	function reset() {
		phase = 'idle';
		result = null;
		error = '';
		progress = 0;
	}

	function pickArchive(files: FileList | null) {
		const f = files?.[0];
		if (!f) return;
		if (!/\.(zip|tar\.gz|tgz)$/i.test(f.name)) {
			error = 'Choose a .zip or .tar.gz file — or drop the project folder itself.';
			phase = 'error';
			return;
		}
		reset();
		archive = f;
		folderFiles = [];
		folderName = '';
	}

	function pickFolder(files: FileList | null) {
		if (!files || files.length === 0) return;
		reset();
		folderFiles = Array.from(files);
		folderName = relPath(folderFiles[0]).split('/')[0] || 'folder';
		archive = null;
	}

	// Dropped folders arrive as directory entries; walk them into File objects
	// with a webkitRelativePath-like path.
	async function filesFromEntry(entry: FileSystemEntry, prefix = ''): Promise<File[]> {
		if (entry.isFile) {
			const file = await new Promise<File>((res, rej) => (entry as FileSystemFileEntry).file(res, rej));
			Object.defineProperty(file, 'webkitRelativePath', { value: prefix + file.name });
			return [file];
		}
		if (SKIP_DIR_NAMES.has(entry.name)) return [];
		const reader = (entry as FileSystemDirectoryEntry).createReader();
		const out: File[] = [];
		for (;;) {
			const batch = await new Promise<FileSystemEntry[]>((res, rej) => reader.readEntries(res, rej));
			if (batch.length === 0) break;
			for (const child of batch) out.push(...(await filesFromEntry(child, `${prefix}${entry.name}/`)));
		}
		return out;
	}
	const SKIP_DIR_NAMES = new Set(['node_modules', '.git', '__MACOSX']);

	async function onDrop(e: DragEvent) {
		e.preventDefault();
		dragging = false;
		const items = e.dataTransfer?.items;
		const entry = items && items.length === 1 ? items[0].webkitGetAsEntry?.() : null;
		if (entry?.isDirectory) {
			reset();
			folderFiles = await filesFromEntry(entry);
			folderName = entry.name;
			archive = null;
		} else {
			pickArchive(e.dataTransfer?.files ?? null);
		}
	}

	async function deploy() {
		if (!ready || !domain) return;
		error = '';
		result = null;
		try {
			let blob: Blob;
			let filename: string;
			if (archive) {
				blob = archive;
				filename = archive.name;
			} else {
				phase = 'zipping';
				const z = await zipFolder(folderFiles);
				if (z.kept === 0) throw new Error('The folder has nothing to deploy after skipping node_modules/.git.');
				blob = z.blob;
				filename = `${folderName}.zip`;
			}
			if (blob.size > MAX_DEPLOY_BYTES) throw new Error('The project is larger than 256 MB.');
			phase = 'uploading';
			progress = 0;
			result = await uploadDeploy(domainId, blob, { type: deployType, clean, filename, entryPoint: showEntryPoint ? entryPoint : '' }, (p) => {
				progress = Math.round(p * 100);
				if (p >= 1) phase = 'deploying';
			});
			phase = 'done';
		} catch (e) {
			error = e instanceof Error ? e.message : 'Deploy failed';
			phase = 'error';
		} finally {
			historyKey++;
		}
	}

	function size(n: number): string {
		return n > 1024 * 1024 ? `${(n / 1024 / 1024).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`;
	}
</script>

<div class="space-y-6">
	<PageHeader
		title="Deploy"
		description="Put a website or app online from a ZIP file or your project folder — no Git or command line needed."
	/>

	{#if loading}
		<Skeleton class="h-64 w-full" />
	{:else if domains.length === 0}
		<Alert.Root>
			<AlertCircle class="h-4 w-4" />
			<Alert.Title>Add a domain first</Alert.Title>
			<Alert.Description>
				A deploy goes to one of your domains or subdomains (for example <code>app.example.com</code>).
				<a href="/domains" class="font-medium text-primary hover:underline">Add a domain</a>, then come back.
			</Alert.Description>
		</Alert.Root>
	{:else}
		<div class="grid gap-6 lg:grid-cols-3">
			<Card.Root class="lg:col-span-2">
				<Card.Header>
					<Card.Title>New deploy</Card.Title>
					<Card.Description>Your site's address must already point to this server (it does for domains added here).</Card.Description>
				</Card.Header>
				<Card.Content class="space-y-5">
					<div class="space-y-2">
						<Label>1. Where should it go?</Label>
						<Select.Root type="single" value={domainId} onValueChange={(v) => { if (v) { domainId = v; reset(); } }}>
							<Select.Trigger class="w-full sm:w-[360px]" aria-label="Site">
								<span>{domain ? domain.domain : 'Choose a site…'}</span>
							</Select.Trigger>
							<Select.Content>
								{#each domains as d (d.id)}
									<Select.Item value={d.id}>{d.domain}</Select.Item>
								{/each}
							</Select.Content>
						</Select.Root>
						<p class="text-xs text-muted-foreground">
							Want a new address like <code>app.yourdomain.com</code>? <a href="/domains" class="text-primary hover:underline">Add a subdomain</a>.
						</p>
					</div>

					<Tabs.Root bind:value={tab}>
						<Tabs.List>
							<Tabs.Trigger value="upload">Upload ZIP or folder</Tabs.Trigger>
							<Tabs.Trigger value="git">Git</Tabs.Trigger>
						</Tabs.List>
						<Tabs.Content value="upload" class="space-y-5 pt-3">
					<div class="space-y-2">
						<Label>2. What should go online?</Label>
						<div
							role="region"
							aria-label="Drop a ZIP file or a project folder"
							class="flex flex-col items-center justify-center gap-3 rounded-lg border-2 border-dashed p-8 text-center transition-colors {dragging ? 'border-primary bg-primary/5' : 'border-border'}"
							ondragover={(e) => { e.preventDefault(); dragging = true; }}
							ondragleave={() => (dragging = false)}
							ondrop={onDrop}
						>
							<CloudUpload class="h-10 w-10 text-muted-foreground" />
							{#if archive}
								<p class="text-sm"><FileArchive class="mr-1 inline h-4 w-4" />{archive.name} <span class="text-muted-foreground">({size(archive.size)})</span></p>
							{:else if folderFiles.length}
								<p class="text-sm">
									<FolderUp class="mr-1 inline h-4 w-4" />Folder <strong>{folderName}</strong>: {folderKept} files
									{#if folderFiles.length > folderKept}<span class="text-muted-foreground">({folderFiles.length - folderKept} in node_modules/.git skipped)</span>{/if}
								</p>
							{:else}
								<p class="text-sm font-medium">Drop your project folder or a ZIP file here</p>
								<p class="text-xs text-muted-foreground">The folder your AI tool made, a downloaded ZIP, or a built <code>dist/</code> folder</p>
							{/if}
							<div class="flex flex-wrap justify-center gap-2">
								<label class="cursor-pointer">
									<input type="file" class="sr-only" accept=".zip,.tar.gz,.tgz,application/zip,application/gzip" onchange={(e) => pickArchive(e.currentTarget.files)} disabled={busy} />
									<span class="inline-flex h-9 items-center gap-2 rounded-md border px-3 text-sm hover:bg-muted"><FileArchive class="h-4 w-4" />Choose ZIP</span>
								</label>
								<label class="cursor-pointer">
									<input type="file" class="sr-only" webkitdirectory onchange={(e) => pickFolder(e.currentTarget.files)} disabled={busy} />
									<span class="inline-flex h-9 items-center gap-2 rounded-md border px-3 text-sm hover:bg-muted"><FolderUp class="h-4 w-4" />Choose folder</span>
								</label>
							</div>
						</div>
					</div>

					<details class="rounded-md border p-3">
						<summary class="cursor-pointer text-sm font-medium">Options</summary>
						<div class="mt-3 space-y-4">
							<div class="space-y-2">
								<Label>Project type</Label>
								<Select.Root type="single" value={deployType} onValueChange={(v) => (deployType = (v as DeployType) || 'auto')}>
									<Select.Trigger class="w-full sm:w-[360px]" aria-label="Project type">
										<span>{TYPES.find((t) => t.value === deployType)?.label}</span>
									</Select.Trigger>
									<Select.Content>
										{#each TYPES as t (t.value)}
											<Select.Item value={t.value} label={t.label}>
												<div class="flex flex-col"><span>{t.label}</span><span class="text-xs text-muted-foreground">{t.hint}</span></div>
											</Select.Item>
										{/each}
									</Select.Content>
								</Select.Root>
							</div>
							{#if showEntryPoint}
								<div class="space-y-2">
									<Label for="entry-point">Start command / entry point <span class="font-normal text-muted-foreground">(optional)</span></Label>
									<Input
										id="entry-point"
										class="w-full font-mono sm:w-[360px]"
										placeholder="detected automatically"
										bind:value={entryPoint}
										disabled={busy}
									/>
									<p class="text-xs text-muted-foreground">
										Only if the app does not start. Node.js: a file such as <code>server.js</code>, or <code>npm start</code>.
										Python: <code>module:object</code> such as <code>main:app</code> (FastAPI) or <code>mysite.wsgi:application</code> (Django); add <code>uvicorn</code> or <code>gunicorn</code> in front to pick the server.
									</p>
								</div>
							{/if}
							<div class="flex items-start gap-2">
								<Checkbox id="clean" checked={clean} onCheckedChange={(v) => (clean = v === true)} />
								<div class="grid gap-1">
									<Label for="clean">Replace everything currently on this site</Label>
									<p class="text-xs text-muted-foreground">Deletes the site's existing files first. Leave off to add/overwrite files only.</p>
								</div>
							</div>
						</div>
					</details>

					{#if clean && domain}
						<Alert.Root variant="destructive">
							<AlertCircle class="h-4 w-4" />
							<Alert.Description>All current files on <strong>{domain.domain}</strong> will be deleted before deploying (for example an existing WordPress site).</Alert.Description>
						</Alert.Root>
					{/if}

					<div class="space-y-3">
						<Button onclick={deploy} disabled={!ready} class="w-full sm:w-auto">
							<CloudUpload class="mr-2 h-4 w-4" />
							{busy ? 'Deploying…' : 'Deploy'}
						</Button>
						{#if phase === 'zipping'}
							<p class="text-sm text-muted-foreground">Packing your folder…</p>
						{:else if phase === 'uploading'}
							<Progress value={progress} max={100} />
							<p class="text-sm text-muted-foreground">Uploading… {progress}%</p>
						{:else if phase === 'deploying'}
							<Progress value={100} max={100} class="animate-pulse" />
							<p class="text-sm text-muted-foreground">Installing and putting it live… source projects are built on the server, which can take a few minutes. Apps are checked to answer before they are called live.</p>
						{/if}
					</div>

					{#if phase === 'error' && error}
						<Alert.Root variant="destructive">
							<AlertCircle class="h-4 w-4" />
							<Alert.Title>Deploy did not finish</Alert.Title>
							<Alert.Description><pre class="whitespace-pre-wrap font-sans text-sm">{error}</pre></Alert.Description>
						</Alert.Root>
					{/if}

					{#if phase === 'done' && result}
						<Alert.Root class="border-green-600/40 bg-green-600/5">
							<CircleCheck class="h-4 w-4 text-green-600" />
							<Alert.Title class="flex flex-wrap items-center gap-2">
								Live <Badge variant="secondary">{TYPE_LABEL[result.detected] ?? result.detected}</Badge>
								{#if result.spa}<Badge variant="outline">Single-page app</Badge>{/if}
							</Alert.Title>
							<Alert.Description class="space-y-3">
								<a href={liveUrl} target="_blank" rel="noopener" class="inline-flex items-center gap-1 font-medium text-primary hover:underline">
									{liveUrl}<ExternalLink class="h-3.5 w-3.5" />
								</a>
								{#if notes.length}
									<ul class="list-disc space-y-1 pl-5 text-sm">
										{#each notes as n (n)}<li>{n}</li>{/each}
									</ul>
								{/if}
								{#if buildLog}
									<button class="text-xs font-medium text-primary hover:underline" onclick={() => (showLog = !showLog)}>{showLog ? 'Hide' : 'Show'} build log</button>
									{#if showLog}<pre class="max-h-72 overflow-auto rounded bg-muted p-3 text-xs">{buildLog.replace(/^Build log \(end\):\n?/, '')}</pre>{/if}
								{/if}
								{#if !domain?.ssl_enabled}
									<p class="text-sm">Tip: turn on free HTTPS for this site under <a href="/ssl" class="text-primary hover:underline">SSL/TLS</a>.</p>
								{/if}
							</Alert.Description>
						</Alert.Root>
					{/if}
						</Tabs.Content>
						<Tabs.Content value="git" class="space-y-3 pt-3 text-sm text-muted-foreground">
							<p class="flex items-start gap-2">
								<GitBranch class="mt-0.5 h-4 w-4 shrink-0" />
								<span>
									Deploying from a Git repository works per app: create a Node.js or Python app on the
									<a href="/apps" class="font-medium text-primary hover:underline">Apps</a> page, then connect its repository there
									(push-to-deploy with a webhook). Private repositories use your
									<a href="/docker/credentials" class="text-primary hover:underline">Git credentials</a>.
								</span>
							</p>
							<p>Your AI assistant can also connect an app's repository (MCP tool <code>git_setup_webhook</code>), deploy it (<code>git_deploy</code>) and show the deploy history (<code>git_deploy_status</code>).</p>
						</Tabs.Content>
					</Tabs.Root>
				</Card.Content>
			</Card.Root>

			<div class="space-y-6">
				{#if domainId}
					<Card.Root>
						<Card.Header><Card.Title class="text-base">Deploy history</Card.Title></Card.Header>
						<Card.Content><DeployHistory {domainId} refreshKey={historyKey} /></Card.Content>
					</Card.Root>
				{/if}
				<Card.Root>
					<Card.Header><Card.Title class="text-base">What works</Card.Title></Card.Header>
					<Card.Content class="space-y-2 text-sm text-muted-foreground">
						<p><strong class="text-foreground">Websites</strong> — HTML/CSS/JS, or a built <code>dist/</code>, <code>build/</code> or <code>out/</code> folder.</p>
						<p><strong class="text-foreground">React, Vue, Vite, Astro source</strong> — built on the server with <code>npm run build</code>.</p>
						<p><strong class="text-foreground">Apps</strong> — Node.js (Express, Next.js…), Python (Flask, FastAPI, Django) and PHP; dependencies are installed and builds run for you.</p>
						<p>We skip <code>node_modules</code> and <code>.git</code>, and never publish <code>.env</code> files on static or plain PHP sites. Set an app's secrets as environment variables on the <a href="/apps" class="text-primary hover:underline">Apps</a> page instead.</p>
						<p><strong class="text-foreground">Docker</strong> — not deployed from here. Run single containers on the <a href="/docker" class="text-primary hover:underline">Docker</a> page; your AI assistant can run a Dockerfile or a compose file on your site (MCP tools <code>deploy_docker</code> / <code>deploy_compose</code>).</p>
					</Card.Content>
				</Card.Root>
				<Card.Root>
					<Card.Header><Card.Title class="flex items-center gap-2 text-base"><Bot class="h-4 w-4" />Deploy from your AI assistant</Card.Title></Card.Header>
					<Card.Content class="space-y-2 text-sm text-muted-foreground">
						<p>Connect Claude or another assistant on the <a href="/mcp" class="text-primary hover:underline">AI / MCP</a> page and just ask it to "deploy this to {domain?.domain ?? 'my site'}".</p>
						{#if domain}
							<p>Or from a terminal, with an API key:</p>
							<pre class="overflow-x-auto rounded bg-muted p-2 text-xs">curl -X POST {origin}/api/v1/domains/{domain.id}/deploy/upload \
  -H "Authorization: Bearer YOUR_API_KEY" \
  -F archive=@project.zip</pre>
						{/if}
					</Card.Content>
				</Card.Root>
			</div>
		</div>
	{/if}
</div>
