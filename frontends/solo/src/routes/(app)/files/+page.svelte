<script lang="ts">
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { untrack } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { toast } from 'svelte-sonner';
	import { cn } from '$lib/utils';
	import { formatBytes } from '$lib/utils/format';
	import { permissionToOctal } from '$lib/utils/format';
	import { filesApi } from '$lib/api/files';
	import { terminalApi, codeServerBaseUrl } from '$lib/api/terminal';
	import type { FileEntry } from '$lib/types';
	import { getLanguageFromFilename, isBinaryFile } from '$lib/utils/monaco-languages';
	import { auth } from '$lib/stores/auth';

	// UI Components
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Checkbox } from '$lib/components/ui/checkbox';
	import { Textarea } from '$lib/components/ui/textarea';
	import { Separator } from '$lib/components/ui/separator';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Table from '$lib/components/ui/table';
	import * as Dialog from '$lib/components/ui/dialog';
	import * as DropdownMenu from '$lib/components/ui/dropdown-menu';
	import * as ContextMenu from '$lib/components/ui/context-menu';
	import * as Card from '$lib/components/ui/card';

	// Icons
	import {
		Upload,
		FilePlus,
		FolderPlus,
		Trash2,
		Download,
		Archive,
		PackageOpen,
		MoreHorizontal,
		Pencil,
		Shield,
		X,
		Save,
		FolderOpen,
		RefreshCw,
		Code,
		Loader2,
		FileWarning
	} from '@lucide/svelte';

	// Custom Components
	import PageHeader from '$lib/components/common/page-header.svelte';
	import ConfirmDialog from '$lib/components/common/confirm-dialog.svelte';
	import EmptyState from '$lib/components/common/empty-state.svelte';
	import FileIcon from '$lib/components/files/file-icon.svelte';
	import BreadcrumbPath from '$lib/components/files/breadcrumb-path.svelte';
	import UploadZone from '$lib/components/files/upload-zone.svelte';

	// ---------------------------------------------------------------------------
	// State
	// ---------------------------------------------------------------------------

	// Directory listing
	let files = $state<FileEntry[]>([]);
	let isLoading = $state(true);
	let loadError = $state('');

	// Selection
	let selectedPaths = $state<Set<string>>(new Set());

	// Dialogs
	let showUploadDialog = $state(false);
	let showNewFileDialog = $state(false);
	let showNewFolderDialog = $state(false);
	let showDeleteConfirm = $state(false);
	let showRenameDialog = $state(false);
	let showChmodDialog = $state(false);
	let showArchiveDialog = $state(false);
	let showExtractDialog = $state(false);

	// New file/folder
	let newFileName = $state('');
	let newFileContent = $state('');
	let newFolderName = $state('');

	// Rename
	let renameTarget = $state<FileEntry | null>(null);
	let renameValue = $state('');

	// Chmod
	let chmodTarget = $state<FileEntry | null>(null);
	let chmodValue = $state('');

	// Archive
	let archiveName = $state('');
	let archiveFormat = $state<'zip' | 'tar.gz'>('zip');

	// Extract
	let extractTarget = $state<FileEntry | null>(null);
	let extractDestination = $state('');

	// File editor (side panel)
	let editorFile = $state<FileEntry | null>(null);
	let editorContent = $state('');
	let editorOriginalContent = $state('');
	let editorLoading = $state(false);
	let editorSaving = $state(false);
	let editorOpen = $state(false);

	// Operation loading state
	let isOperating = $state(false);

	// VS Code launcher
	let launchingVSCode = $state(false);

	// Binary file flag
	let editorIsBinary = $state(false);

	// Plan permissions — admins always have access
	let canCodeserver = $state(false);

	$effect(() => {
		const unsub = auth.subscribe((state) => {
			if (state.user) {
				const isAdmin = state.user.role === 'admin';
				canCodeserver = isAdmin || state.user.allow_codeserver;
			}
		});
		return unsub;
	});

	// ---------------------------------------------------------------------------
	// Derived
	// ---------------------------------------------------------------------------

	let currentPath = $derived(page.url.searchParams.get('path') || '/');
	let editorDirty = $derived(editorOpen && editorContent !== editorOriginalContent);

	let sortedFiles = $derived.by(() => {
		return [...files].sort((a, b) => {
			// Directories first
			if (a.is_dir && !b.is_dir) return -1;
			if (!a.is_dir && b.is_dir) return 1;
			return a.name.localeCompare(b.name);
		});
	});

	let allSelected = $derived(
		files.length > 0 && selectedPaths.size === files.length
	);

	let someSelected = $derived(
		selectedPaths.size > 0 && selectedPaths.size < files.length
	);

	let selectedFiles = $derived(
		files.filter((f) => selectedPaths.has(f.path))
	);

	let singleSelectedFile = $derived(
		selectedFiles.length === 1 ? selectedFiles[0] : null
	);

	let isArchiveFile = $derived.by(() => {
		if (!singleSelectedFile || singleSelectedFile.is_dir) return false;
		const ext = singleSelectedFile.name.split('.').pop()?.toLowerCase() ?? '';
		return ['zip', 'tar', 'gz', 'rar', 'tgz'].includes(ext)
			|| singleSelectedFile.name.endsWith('.tar.gz');
	});

	// ---------------------------------------------------------------------------
	// Data Loading
	// ---------------------------------------------------------------------------

	async function loadFiles() {
		isLoading = true;
		loadError = '';
		selectedPaths = new Set();
		try {
			files = await filesApi.list(currentPath);
		} catch (err) {
			loadError = err instanceof Error ? err.message : 'Failed to load files';
			files = [];
		} finally {
			isLoading = false;
		}
	}

	// Load files when path changes
	$effect(() => {
		const _path = currentPath;
		untrack(() => loadFiles());
	});

	// Warn before navigating away with unsaved editor changes
	$effect(() => {
		if (editorDirty) {
			const handler = (e: BeforeUnloadEvent) => {
				e.preventDefault();
			};
			window.addEventListener('beforeunload', handler);
			return () => window.removeEventListener('beforeunload', handler);
		}
	});

	// ---------------------------------------------------------------------------
	// Navigation
	// ---------------------------------------------------------------------------

	function navigateTo(path: string) {
		const normalized = path === '/' ? '/' : path.replace(/\/+$/, '');
		goto(`/files?path=${encodeURIComponent(normalized)}`);
	}

	function handleFileClick(file: FileEntry) {
		if (file.is_dir) {
			navigateTo(file.path);
		} else {
			openEditor(file);
		}
	}

	// ---------------------------------------------------------------------------
	// Selection
	// ---------------------------------------------------------------------------

	function toggleSelect(path: string) {
		const next = new Set(selectedPaths);
		if (next.has(path)) {
			next.delete(path);
		} else {
			next.add(path);
		}
		selectedPaths = next;
	}

	function toggleSelectAll() {
		if (allSelected) {
			selectedPaths = new Set();
		} else {
			selectedPaths = new Set(files.map((f) => f.path));
		}
	}

	// ---------------------------------------------------------------------------
	// File Operations
	// ---------------------------------------------------------------------------

	async function createFile() {
		if (!newFileName.trim()) return;
		isOperating = true;
		try {
			const filePath = currentPath === '/'
				? `/${newFileName.trim()}`
				: `${currentPath}/${newFileName.trim()}`;
			await filesApi.create({
				path: filePath,
				is_dir: false,
				content: newFileContent || undefined
			});
			toast.success(`File "${newFileName.trim()}" created`);
			showNewFileDialog = false;
			newFileName = '';
			newFileContent = '';
			await loadFiles();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to create file');
		} finally {
			isOperating = false;
		}
	}

	async function createFolder() {
		if (!newFolderName.trim()) return;
		isOperating = true;
		try {
			const folderPath = currentPath === '/'
				? `/${newFolderName.trim()}`
				: `${currentPath}/${newFolderName.trim()}`;
			await filesApi.create({
				path: folderPath,
				is_dir: true
			});
			toast.success(`Folder "${newFolderName.trim()}" created`);
			showNewFolderDialog = false;
			newFolderName = '';
			await loadFiles();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to create folder');
		} finally {
			isOperating = false;
		}
	}

	async function deleteSelected() {
		if (selectedPaths.size === 0) return;
		isOperating = true;
		try {
			const paths = Array.from(selectedPaths);
			const result = await filesApi.delete(paths);
			toast.success(`${result.deleted} item${result.deleted !== 1 ? 's' : ''} deleted`);
			showDeleteConfirm = false;
			await loadFiles();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to delete');
			// Rethrow so <ConfirmDialog> keeps the dialog open on failure —
			// it only closes when onConfirm resolves.
			throw err;
		} finally {
			isOperating = false;
		}
	}

	async function downloadFile(file: FileEntry) {
		try {
			await filesApi.download(file.path);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Download failed');
		}
	}

	function openRenameDialog(file: FileEntry) {
		renameTarget = file;
		renameValue = file.name;
		showRenameDialog = true;
	}

	async function renameFile() {
		if (!renameTarget || !renameValue.trim()) return;
		isOperating = true;
		try {
			const parentDir = renameTarget.path.substring(0, renameTarget.path.lastIndexOf('/'));
			const newPath = parentDir ? `${parentDir}/${renameValue.trim()}` : `/${renameValue.trim()}`;
			await filesApi.rename(renameTarget.path, newPath);
			toast.success(`Renamed to "${renameValue.trim()}"`);
			showRenameDialog = false;
			renameTarget = null;
			renameValue = '';
			await loadFiles();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Rename failed');
		} finally {
			isOperating = false;
		}
	}

	function openChmodDialog(file: FileEntry) {
		chmodTarget = file;
		chmodValue = permissionToOctal(file.permissions);
		showChmodDialog = true;
	}

	async function applyChmod() {
		if (!chmodTarget || !chmodValue.trim()) return;
		isOperating = true;
		try {
			await filesApi.chmod(chmodTarget.path, chmodValue.trim());
			toast.success(`Permissions changed to ${chmodValue.trim()}`);
			showChmodDialog = false;
			chmodTarget = null;
			chmodValue = '';
			await loadFiles();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Chmod failed');
		} finally {
			isOperating = false;
		}
	}

	async function archiveSelected() {
		if (selectedPaths.size === 0 || !archiveName.trim()) return;
		isOperating = true;
		try {
			const paths = Array.from(selectedPaths);
			const ext = archiveFormat === 'zip' ? '.zip' : '.tar.gz';
			const destName = archiveName.trim().endsWith(ext)
				? archiveName.trim()
				: `${archiveName.trim()}${ext}`;
			const destination = currentPath === '/'
				? `/${destName}`
				: `${currentPath}/${destName}`;
			await filesApi.archive(paths, destination, archiveFormat);
			toast.success(`Archive "${destName}" created`);
			showArchiveDialog = false;
			archiveName = '';
			archiveFormat = 'zip';
			await loadFiles();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Archive failed');
		} finally {
			isOperating = false;
		}
	}

	async function extractArchive() {
		if (!extractTarget || !extractDestination.trim()) return;
		isOperating = true;
		try {
			await filesApi.extract(extractTarget.path, extractDestination.trim());
			toast.success('Archive extracted successfully');
			showExtractDialog = false;
			extractTarget = null;
			extractDestination = '';
			await loadFiles();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Extract failed');
		} finally {
			isOperating = false;
		}
	}

	// ---------------------------------------------------------------------------
	// Editor
	// ---------------------------------------------------------------------------

	const MAX_EDITOR_SIZE = 5 * 1024 * 1024; // 5 MB

	async function openEditor(file: FileEntry) {
		if (file.size > MAX_EDITOR_SIZE) {
			toast.error(
				`File too large to edit (${formatBytes(file.size)}). Maximum: ${formatBytes(MAX_EDITOR_SIZE)}`
			);
			return;
		}

		editorFile = file;
		editorOpen = true;

		if (isBinaryFile(file.name)) {
			editorIsBinary = true;
			editorLoading = false;
			editorContent = '';
			editorOriginalContent = '';
			return;
		}

		editorIsBinary = false;
		editorLoading = true;
		try {
			const result = await filesApi.readContent(file.path);
			editorContent = result.content;
			editorOriginalContent = result.content;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to read file');
			editorOpen = false;
			editorFile = null;
		} finally {
			editorLoading = false;
		}
	}

	async function saveEditorContent() {
		if (!editorFile) return;
		editorSaving = true;
		try {
			await filesApi.writeContent(editorFile.path, editorContent);
			editorOriginalContent = editorContent;
			toast.success('File saved');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to save file');
		} finally {
			editorSaving = false;
		}
	}

	function closeEditor() {
		if (editorDirty) {
			if (!confirm('You have unsaved changes. Discard them?')) return;
		}
		editorOpen = false;
		editorFile = null;
		editorContent = '';
		editorOriginalContent = '';
		editorIsBinary = false;
	}

	function handleEditorKeydown(e: KeyboardEvent) {
		// Skip events originating from Monaco — it has its own Ctrl+S handler
		if ((e.target as HTMLElement)?.closest('.monaco-editor')) return;
		if ((e.ctrlKey || e.metaKey) && e.key === 's') {
			e.preventDefault();
			saveEditorContent();
		}
	}

	async function openInVSCode() {
		launchingVSCode = true;
		try {
			const session = await terminalApi.ensureCodeServer();
			const baseUrl = codeServerBaseUrl(session, window.location);
			// Auto-login by POSTing the password via a hidden form.
			// code-server sets a session cookie and redirects to the editor.
			const form = document.createElement('form');
			form.method = 'POST';
			form.action = `${baseUrl}/login`;
			form.target = '_blank';
			const input = document.createElement('input');
			input.type = 'hidden';
			input.name = 'password';
			input.value = session.session_token;
			form.appendChild(input);
			document.body.appendChild(form);
			form.submit();
			document.body.removeChild(form);
			toast.success('VS Code opened in new tab');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to open VS Code');
		} finally {
			launchingVSCode = false;
		}
	}

	// ---------------------------------------------------------------------------
	// Helpers
	// ---------------------------------------------------------------------------

	function formatDate(dateStr: string | null): string {
		if (!dateStr) return '-';
		try {
			const d = new Date(dateStr);
			return d.toLocaleDateString(undefined, {
				year: 'numeric',
				month: 'short',
				day: 'numeric',
				hour: '2-digit',
				minute: '2-digit'
			});
		} catch {
			return dateStr;
		}
	}

	function isArchiveName(name: string): boolean {
		const ext = name.split('.').pop()?.toLowerCase() ?? '';
		return ['zip', 'tar', 'gz', 'tgz'].includes(ext) || name.endsWith('.tar.gz');
	}

	/** Right-click → Compress: archive just this file or folder (named after it). */
	function compressItem(file: FileEntry) {
		selectedPaths = new Set([file.path]);
		archiveName = file.name;
		archiveFormat = 'zip';
		showArchiveDialog = true;
	}

	function openExtractDialog(file: FileEntry) {
		extractTarget = file;
		extractDestination = currentPath;
		showExtractDialog = true;
	}

	function deleteSingleFile(file: FileEntry) {
		selectedPaths = new Set([file.path]);
		showDeleteConfirm = true;
	}
</script>

<svelte:head>
	<title>{pageTitle('File Manager', $branding.panel_name)}</title>
</svelte:head>

<div class="flex h-full gap-0">
	<!-- Main content area -->
	<div class={cn('min-w-0 flex-1 space-y-4 transition-all duration-300', editorOpen && 'mr-[640px]')}>
		<!-- Page Header -->
		<PageHeader title="File Manager" description="Browse, upload, and manage your files">
			{#snippet actions()}
				<Button variant="outline" size="sm" onclick={loadFiles} disabled={isLoading}>
					<RefreshCw class={cn('mr-2 h-4 w-4', isLoading && 'animate-spin')} />
					Refresh
				</Button>
			{/snippet}
		</PageHeader>

		<!-- Breadcrumb Navigation -->
		<BreadcrumbPath path={currentPath} onnavigate={navigateTo} />

		<!-- Toolbar -->
		<div class="flex flex-wrap items-center gap-2">
			<Button
				variant="outline"
				size="sm"
				onclick={() => (showUploadDialog = true)}
			>
				<Upload class="mr-2 h-4 w-4" />
				Upload
			</Button>

			<Button
				variant="outline"
				size="sm"
				onclick={() => {
					newFileName = '';
					newFileContent = '';
					showNewFileDialog = true;
				}}
			>
				<FilePlus class="mr-2 h-4 w-4" />
				New File
			</Button>

			<Button
				variant="outline"
				size="sm"
				onclick={() => {
					newFolderName = '';
					showNewFolderDialog = true;
				}}
			>
				<FolderPlus class="mr-2 h-4 w-4" />
				New Folder
			</Button>

			<Separator orientation="vertical" class="!h-6" />

			<Button
				variant="outline"
				size="sm"
				disabled={selectedPaths.size === 0}
				onclick={() => (showDeleteConfirm = true)}
			>
				<Trash2 class="mr-2 h-4 w-4" />
				Delete
			</Button>

			<Button
				variant="outline"
				size="sm"
				disabled={!singleSelectedFile || singleSelectedFile.is_dir}
				onclick={() => {
					if (singleSelectedFile) downloadFile(singleSelectedFile);
				}}
			>
				<Download class="mr-2 h-4 w-4" />
				Download
			</Button>

			<Separator orientation="vertical" class="!h-6" />

			<Button
				variant="outline"
				size="sm"
				disabled={selectedPaths.size === 0}
				onclick={() => {
					archiveName = '';
					archiveFormat = 'zip';
					showArchiveDialog = true;
				}}
			>
				<Archive class="mr-2 h-4 w-4" />
				Archive
			</Button>

			<Button
				variant="outline"
				size="sm"
				disabled={!isArchiveFile}
				onclick={() => {
					if (singleSelectedFile) openExtractDialog(singleSelectedFile);
				}}
			>
				<PackageOpen class="mr-2 h-4 w-4" />
				Extract
			</Button>

			{#if canCodeserver}
				<Separator orientation="vertical" class="!h-6" />

				<Button
					variant="outline"
					size="sm"
					onclick={openInVSCode}
					disabled={launchingVSCode}
				>
					{#if launchingVSCode}
						<Loader2 class="mr-2 h-4 w-4 animate-spin" />
						Opening...
					{:else}
						<Code class="mr-2 h-4 w-4" />
						Open in VS Code
					{/if}
				</Button>
			{/if}
		</div>

		<!-- File Table -->
		<Card.Root>
			<Card.Content class="p-0">
				{#if isLoading}
					<!-- Loading Skeleton -->
					<div class="p-4 space-y-3">
						{#each { length: 8 } as _}
							<div class="flex items-center gap-4">
								<Skeleton class="h-4 w-4" />
								<Skeleton class="h-4 w-4" />
								<Skeleton class="h-4 w-48" />
								<Skeleton class="ml-auto h-4 w-16" />
								<Skeleton class="h-4 w-20" />
								<Skeleton class="h-4 w-32" />
								<Skeleton class="h-4 w-8" />
							</div>
						{/each}
					</div>
				{:else if loadError}
					<div class="p-8 text-center">
						<p class="text-sm text-destructive">{loadError}</p>
						<Button variant="outline" size="sm" class="mt-4" onclick={loadFiles}>
							Try again
						</Button>
					</div>
				{:else if files.length === 0}
					<EmptyState
						icon={FolderOpen}
						title="Empty directory"
						description="This folder has no files. Upload or create a new file to get started."
					>
						{#snippet actions()}
							<div class="flex gap-2">
								<Button
									variant="outline"
									size="sm"
									onclick={() => (showUploadDialog = true)}
								>
									<Upload class="mr-2 h-4 w-4" />
									Upload Files
								</Button>
								<Button
									variant="outline"
									size="sm"
									onclick={() => {
										newFileName = '';
										newFileContent = '';
										showNewFileDialog = true;
									}}
								>
									<FilePlus class="mr-2 h-4 w-4" />
									New File
								</Button>
							</div>
						{/snippet}
					</EmptyState>
				{:else}
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head class="w-10">
									<Checkbox
										checked={allSelected}
										indeterminate={someSelected}
										onCheckedChange={toggleSelectAll}
									/>
								</Table.Head>
								<Table.Head class="min-w-[200px]">Name</Table.Head>
								<Table.Head class="w-24">Size</Table.Head>
								<Table.Head class="w-28">Permissions</Table.Head>
								<Table.Head class="w-44">Modified</Table.Head>
								<Table.Head class="w-12">
									<span class="sr-only">Actions</span>
								</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each sortedFiles as file (file.path)}
								<ContextMenu.Root>
									<ContextMenu.Trigger>
										{#snippet child({ props })}
											<Table.Row
												{...props}
												class={cn(
													'cursor-default',
													selectedPaths.has(file.path) && 'bg-muted/50'
												)}
											>
												<Table.Cell onclick={(e: MouseEvent) => e.stopPropagation()}>
													<Checkbox
														checked={selectedPaths.has(file.path)}
														onCheckedChange={() => toggleSelect(file.path)}
													/>
												</Table.Cell>
												<Table.Cell>
													<button
														class="flex items-center gap-2 text-left hover:underline"
														onclick={() => handleFileClick(file)}
													>
														<FileIcon name={file.name} is_dir={file.is_dir} />
														<span class="truncate">{file.name}</span>
													</button>
												</Table.Cell>
												<Table.Cell class="text-muted-foreground">
													{file.is_dir ? '-' : formatBytes(file.size)}
												</Table.Cell>
												<Table.Cell>
													<button
														class="font-mono text-xs text-muted-foreground hover:text-foreground hover:underline"
														onclick={() => openChmodDialog(file)}
													>
														{file.permissions}
													</button>
												</Table.Cell>
												<Table.Cell class="text-sm text-muted-foreground">
													{formatDate(file.modified)}
												</Table.Cell>
												<Table.Cell>
													<DropdownMenu.Root>
														<DropdownMenu.Trigger>
															{#snippet child({ props })}
																<Button
																	{...props}
																	variant="ghost"
																	size="icon"
																	class="h-8 w-8"
																>
																	<MoreHorizontal class="h-4 w-4" />
																	<span class="sr-only">Actions</span>
																</Button>
															{/snippet}
														</DropdownMenu.Trigger>
														<DropdownMenu.Content align="end">
															<DropdownMenu.Item
																onclick={() => handleFileClick(file)}
															>
																{#if file.is_dir}
																	<FolderOpen class="mr-2 h-4 w-4" />
																	Open Folder
																{:else}
																	<FilePlus class="mr-2 h-4 w-4" />
																	Open in Editor
																{/if}
															</DropdownMenu.Item>
															{#if !file.is_dir}
																<DropdownMenu.Item
																	onclick={() => downloadFile(file)}
																>
																	<Download class="mr-2 h-4 w-4" />
																	Download
																</DropdownMenu.Item>
															{/if}
															{#if canCodeserver}
																<DropdownMenu.Item onclick={openInVSCode}>
																	<Code class="mr-2 h-4 w-4" />
																	Open in VS Code
																</DropdownMenu.Item>
															{/if}
															<DropdownMenu.Separator />
															<DropdownMenu.Item
																onclick={() => openRenameDialog(file)}
															>
																<Pencil class="mr-2 h-4 w-4" />
																Rename
															</DropdownMenu.Item>
															<DropdownMenu.Item
																onclick={() => openChmodDialog(file)}
															>
																<Shield class="mr-2 h-4 w-4" />
																Permissions
															</DropdownMenu.Item>
															<DropdownMenu.Item onclick={() => compressItem(file)}>
																<Archive class="mr-2 h-4 w-4" />
																Compress…
															</DropdownMenu.Item>
															{#if !file.is_dir && isArchiveName(file.name)}
																<DropdownMenu.Item onclick={() => openExtractDialog(file)}>
																	<PackageOpen class="mr-2 h-4 w-4" />
																	Extract…
																</DropdownMenu.Item>
															{/if}
															<DropdownMenu.Separator />
															<DropdownMenu.Item
																class="text-destructive focus:text-destructive"
																onclick={() => deleteSingleFile(file)}
															>
																<Trash2 class="mr-2 h-4 w-4" />
																Delete
															</DropdownMenu.Item>
														</DropdownMenu.Content>
													</DropdownMenu.Root>
												</Table.Cell>
											</Table.Row>
										{/snippet}
									</ContextMenu.Trigger>
									<ContextMenu.Content>
										<ContextMenu.Item onclick={() => handleFileClick(file)}>
											{#if file.is_dir}
												<FolderOpen class="mr-2 h-4 w-4" />
												Open Folder
											{:else}
												<FilePlus class="mr-2 h-4 w-4" />
												Open in Editor
											{/if}
										</ContextMenu.Item>
										{#if !file.is_dir}
											<ContextMenu.Item onclick={() => downloadFile(file)}>
												<Download class="mr-2 h-4 w-4" />
												Download
											</ContextMenu.Item>
										{/if}
										{#if canCodeserver}
											<ContextMenu.Item onclick={openInVSCode}>
												<Code class="mr-2 h-4 w-4" />
												Open in VS Code
											</ContextMenu.Item>
										{/if}
										<ContextMenu.Separator />
										<ContextMenu.Item onclick={() => openRenameDialog(file)}>
											<Pencil class="mr-2 h-4 w-4" />
											Rename
										</ContextMenu.Item>
										<ContextMenu.Item onclick={() => openChmodDialog(file)}>
											<Shield class="mr-2 h-4 w-4" />
											Permissions
										</ContextMenu.Item>
										<ContextMenu.Item onclick={() => compressItem(file)}>
											<Archive class="mr-2 h-4 w-4" />
											Compress…
										</ContextMenu.Item>
										{#if !file.is_dir && isArchiveName(file.name)}
											<ContextMenu.Item onclick={() => openExtractDialog(file)}>
												<PackageOpen class="mr-2 h-4 w-4" />
												Extract…
											</ContextMenu.Item>
										{/if}
										<ContextMenu.Separator />
										<ContextMenu.Item
											class="text-destructive focus:text-destructive"
											onclick={() => deleteSingleFile(file)}
										>
											<Trash2 class="mr-2 h-4 w-4" />
											Delete
										</ContextMenu.Item>
									</ContextMenu.Content>
								</ContextMenu.Root>
							{/each}
						</Table.Body>
					</Table.Root>
				{/if}
			</Card.Content>
		</Card.Root>
	</div>

	<!-- File Editor Side Panel -->
	{#if editorOpen}
		<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
		<div
			class="fixed inset-y-0 right-0 z-40 flex w-[640px] flex-col border-l bg-background shadow-lg transition-transform duration-300"
			role="region"
			aria-label="File editor"
			onkeydown={handleEditorKeydown}
		>
			<!-- Editor Header -->
			<div class="flex items-center justify-between border-b px-4 py-3">
				<div class="flex items-center gap-2 overflow-hidden">
					{#if editorFile}
						<FileIcon name={editorFile.name} is_dir={false} />
						<span class="truncate text-sm font-medium">{editorFile.name}</span>
					{/if}
				</div>
				<div class="flex items-center gap-1">
					{#if !editorIsBinary}
						<Button
							variant="outline"
							size="sm"
							onclick={saveEditorContent}
							disabled={editorLoading || editorSaving}
						>
							<Save class="mr-2 h-4 w-4" />
							{editorSaving ? 'Saving...' : 'Save'}
						</Button>
					{/if}
					<Button variant="ghost" size="icon" class="h-8 w-8" onclick={closeEditor}>
						<X class="h-4 w-4" />
						<span class="sr-only">Close</span>
					</Button>
				</div>
			</div>

			<!-- Editor Body -->
			<div class="flex-1 overflow-hidden">
				{#if editorLoading}
					<div class="space-y-2 p-4">
						<Skeleton class="h-4 w-full" />
						<Skeleton class="h-4 w-3/4" />
						<Skeleton class="h-4 w-5/6" />
						<Skeleton class="h-4 w-2/3" />
						<Skeleton class="h-4 w-full" />
						<Skeleton class="h-4 w-4/5" />
					</div>
				{:else if editorIsBinary}
					<div class="flex h-full flex-col items-center justify-center gap-4 p-8 text-center">
						<FileWarning class="h-12 w-12 text-muted-foreground" />
						<div>
							<p class="text-sm font-medium">Cannot edit this file</p>
							<p class="mt-1 text-sm text-muted-foreground">
								This file type cannot be edited in the browser. Use Download to save it locally.
							</p>
						</div>
						{#if editorFile}
							<Button variant="outline" size="sm" onclick={() => { if (editorFile) downloadFile(editorFile); }}>
								<Download class="mr-2 h-4 w-4" />
								Download
							</Button>
						{/if}
					</div>
				{:else}
					{#await import('$lib/components/files/monaco-editor.svelte') then { default: MonacoEditor }}
						<MonacoEditor
							bind:value={editorContent}
							language={getLanguageFromFilename(editorFile?.name ?? '')}
							onSave={saveEditorContent}
						/>
					{/await}
				{/if}
			</div>
		</div>
	{/if}
</div>

<!-- ========================================================================= -->
<!-- DIALOGS                                                                   -->
<!-- ========================================================================= -->

<!-- Upload Dialog -->
<Dialog.Root bind:open={showUploadDialog}>
	<Dialog.Content class="sm:max-w-lg">
		<Dialog.Header>
			<Dialog.Title>Upload Files</Dialog.Title>
			<Dialog.Description>
				Upload files to <span class="font-mono text-foreground">{currentPath}</span>
			</Dialog.Description>
		</Dialog.Header>
		<UploadZone
			currentPath={currentPath}
			onupload={() => {
				showUploadDialog = false;
				loadFiles();
			}}
		/>
	</Dialog.Content>
</Dialog.Root>

<!-- New File Dialog -->
<Dialog.Root bind:open={showNewFileDialog}>
	<Dialog.Content class="sm:max-w-lg">
		<Dialog.Header>
			<Dialog.Title>Create New File</Dialog.Title>
			<Dialog.Description>
				Create a new file in <span class="font-mono text-foreground">{currentPath}</span>
			</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-4 py-2">
			<div class="space-y-2">
				<label for="new-file-name" class="text-sm font-medium">File Name</label>
				<Input
					id="new-file-name"
					bind:value={newFileName}
					placeholder="index.html"
				/>
			</div>
			<div class="space-y-2">
				<label for="new-file-content" class="text-sm font-medium">
					Content <span class="text-muted-foreground">(optional)</span>
				</label>
				<Textarea
					id="new-file-content"
					bind:value={newFileContent}
					placeholder="File contents..."
					class="min-h-[120px] font-mono text-sm"
				/>
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (showNewFileDialog = false)}>
				Cancel
			</Button>
			<Button onclick={createFile} disabled={!newFileName.trim() || isOperating}>
				{isOperating ? 'Creating...' : 'Create File'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- New Folder Dialog -->
<Dialog.Root bind:open={showNewFolderDialog}>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>Create New Folder</Dialog.Title>
			<Dialog.Description>
				Create a new folder in <span class="font-mono text-foreground">{currentPath}</span>
			</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-2 py-2">
			<label for="new-folder-name" class="text-sm font-medium">Folder Name</label>
			<Input
				id="new-folder-name"
				bind:value={newFolderName}
				placeholder="new-folder"
			/>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (showNewFolderDialog = false)}>
				Cancel
			</Button>
			<Button onclick={createFolder} disabled={!newFolderName.trim() || isOperating}>
				{isOperating ? 'Creating...' : 'Create Folder'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Rename Dialog -->
<Dialog.Root bind:open={showRenameDialog}>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>Rename</Dialog.Title>
			<Dialog.Description>
				Enter a new name for <span class="font-mono text-foreground">{renameTarget?.name}</span>
			</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-2 py-2">
			<label for="rename-input" class="text-sm font-medium">New Name</label>
			<Input id="rename-input" bind:value={renameValue} />
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (showRenameDialog = false)}>
				Cancel
			</Button>
			<Button onclick={renameFile} disabled={!renameValue.trim() || isOperating}>
				{isOperating ? 'Renaming...' : 'Rename'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Chmod Dialog -->
<Dialog.Root bind:open={showChmodDialog}>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>Change Permissions</Dialog.Title>
			<Dialog.Description>
				Set permissions for <span class="font-mono text-foreground">{chmodTarget?.name}</span>
			</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-2 py-2">
			<label for="chmod-input" class="text-sm font-medium">Octal Mode</label>
			<Input
				id="chmod-input"
				bind:value={chmodValue}
				placeholder="755"
				maxlength={4}
				class="font-mono"
			/>
			<p class="text-xs text-muted-foreground">
				Common values: 755 (rwxr-xr-x), 644 (rw-r--r--), 600 (rw-------)
			</p>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (showChmodDialog = false)}>
				Cancel
			</Button>
			<Button onclick={applyChmod} disabled={!chmodValue.trim() || isOperating}>
				{isOperating ? 'Applying...' : 'Apply'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Archive Dialog -->
<Dialog.Root bind:open={showArchiveDialog}>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>Create Archive</Dialog.Title>
			<Dialog.Description>
				Archive {selectedPaths.size} selected item{selectedPaths.size !== 1 ? 's' : ''}
			</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-4 py-2">
			<div class="space-y-2">
				<label for="archive-name" class="text-sm font-medium">Archive Name</label>
				<Input
					id="archive-name"
					bind:value={archiveName}
					placeholder="archive"
				/>
			</div>
			<div class="space-y-2">
				<span class="text-sm font-medium">Format</span>
				<div class="flex gap-4" role="radiogroup" aria-label="Archive format">
					<label class="flex items-center gap-2 text-sm">
						<input
							type="radio"
							name="archive-format"
							value="zip"
							bind:group={archiveFormat}
							class="accent-primary"
						/>
						.zip
					</label>
					<label class="flex items-center gap-2 text-sm">
						<input
							type="radio"
							name="archive-format"
							value="tar.gz"
							bind:group={archiveFormat}
							class="accent-primary"
						/>
						.tar.gz
					</label>
				</div>
			</div>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (showArchiveDialog = false)}>
				Cancel
			</Button>
			<Button onclick={archiveSelected} disabled={!archiveName.trim() || isOperating}>
				{isOperating ? 'Creating...' : 'Create Archive'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Extract Dialog -->
<Dialog.Root bind:open={showExtractDialog}>
	<Dialog.Content class="sm:max-w-md">
		<Dialog.Header>
			<Dialog.Title>Extract Archive</Dialog.Title>
			<Dialog.Description>
				Extract <span class="font-mono text-foreground">{extractTarget?.name}</span>
			</Dialog.Description>
		</Dialog.Header>
		<div class="space-y-2 py-2">
			<label for="extract-dest" class="text-sm font-medium">Destination Path</label>
			<Input
				id="extract-dest"
				bind:value={extractDestination}
				placeholder="/public_html"
				class="font-mono"
			/>
		</div>
		<Dialog.Footer>
			<Button variant="outline" onclick={() => (showExtractDialog = false)}>
				Cancel
			</Button>
			<Button onclick={extractArchive} disabled={!extractDestination.trim() || isOperating}>
				{isOperating ? 'Extracting...' : 'Extract'}
			</Button>
		</Dialog.Footer>
	</Dialog.Content>
</Dialog.Root>

<!-- Delete Confirmation -->
<ConfirmDialog
	bind:open={showDeleteConfirm}
	title="Delete {selectedPaths.size} item{selectedPaths.size !== 1 ? 's' : ''}?"
	description="This action cannot be undone. The selected files and folders will be permanently deleted."
	confirmLabel={isOperating ? 'Deleting...' : 'Delete'}
	onConfirm={deleteSelected}
/>
