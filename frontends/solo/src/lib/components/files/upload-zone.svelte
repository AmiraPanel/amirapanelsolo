<script lang="ts">
	import { filesApi } from '$lib/api/files';
	import { toast } from 'svelte-sonner';
	import { Progress } from '$lib/components/ui/progress';
	import { Upload, FileUp } from '@lucide/svelte';
	import { cn } from '$lib/utils';

	let {
		currentPath,
		onupload
	}: {
		currentPath: string;
		onupload: () => void;
	} = $props();

	let isDragging = $state(false);
	let isUploading = $state(false);
	let fileInput: HTMLInputElement | undefined = $state();

	function handleDragEnter(e: DragEvent) {
		e.preventDefault();
		isDragging = true;
	}

	function handleDragOver(e: DragEvent) {
		e.preventDefault();
		isDragging = true;
	}

	function handleDragLeave(e: DragEvent) {
		e.preventDefault();
		// Only set false if we're leaving the drop zone entirely
		const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
		const x = e.clientX;
		const y = e.clientY;
		if (x < rect.left || x > rect.right || y < rect.top || y > rect.bottom) {
			isDragging = false;
		}
	}

	function handleDrop(e: DragEvent) {
		e.preventDefault();
		isDragging = false;
		const files = e.dataTransfer?.files;
		if (files && files.length > 0) {
			uploadFiles(files);
		}
	}

	function handleFileSelect(e: Event) {
		const input = e.target as HTMLInputElement;
		if (input.files && input.files.length > 0) {
			uploadFiles(input.files);
		}
	}

	async function uploadFiles(files: FileList) {
		isUploading = true;
		try {
			await filesApi.upload(currentPath, files);
			const count = files.length;
			toast.success(`${count} file${count > 1 ? 's' : ''} uploaded successfully`);
			onupload();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Upload failed');
		} finally {
			isUploading = false;
			// Reset input so the same file can be re-selected
			if (fileInput) {
				fileInput.value = '';
			}
		}
	}

	function openFilePicker() {
		fileInput?.click();
	}

	function handleKeyDown(e: KeyboardEvent) {
		if (e.key === 'Enter' || e.key === ' ') {
			e.preventDefault();
			openFilePicker();
		}
	}
</script>

<input
	bind:this={fileInput}
	type="file"
	multiple
	class="hidden"
	onchange={handleFileSelect}
/>

<div
	class={cn(
		'relative flex min-h-[200px] cursor-pointer flex-col items-center justify-center rounded-lg border-2 border-dashed p-8 text-center transition-colors',
		isDragging
			? 'border-primary bg-primary/5 text-primary'
			: 'border-muted-foreground/25 text-muted-foreground hover:border-muted-foreground/50 hover:bg-muted/50'
	)}
	ondragenter={handleDragEnter}
	ondragover={handleDragOver}
	ondragleave={handleDragLeave}
	ondrop={handleDrop}
	onclick={openFilePicker}
	onkeydown={handleKeyDown}
	role="button"
	tabindex="0"
	aria-label="Upload files by clicking or dragging"
>
	{#if isUploading}
		<FileUp class="mb-3 h-10 w-10 animate-bounce" />
		<p class="mb-1 text-sm font-medium">Uploading...</p>
		<div class="mt-3 w-full max-w-xs">
			<Progress value={undefined} class="h-2" />
		</div>
	{:else}
		<Upload class="mb-3 h-10 w-10" />
		<p class="mb-1 text-sm font-medium">
			{#if isDragging}
				Drop files here
			{:else}
				Drag and drop files here, or click to browse
			{/if}
		</p>
		<p class="text-xs">
			Uploading to <span class="font-mono">{currentPath || '/'}</span>
		</p>
	{/if}
</div>
