<script lang="ts">
	import {
		File,
		FileCode,
		FileJson,
		FileText,
		FolderOpen,
		Image,
		Archive
	} from '@lucide/svelte';
	import type { Component } from 'svelte';
	import { cn } from '$lib/utils';

	let {
		name,
		is_dir,
		class: className = ''
	}: {
		name: string;
		is_dir: boolean;
		class?: string;
	} = $props();

	interface IconMapping {
		icon: Component;
		color: string;
	}

	const extensionMap: Record<string, IconMapping> = {
		// Web markup
		html: { icon: FileCode, color: 'text-orange-500' },
		htm: { icon: FileCode, color: 'text-orange-500' },
		// JavaScript / TypeScript
		js: { icon: FileCode, color: 'text-yellow-500' },
		ts: { icon: FileCode, color: 'text-yellow-500' },
		jsx: { icon: FileCode, color: 'text-yellow-500' },
		tsx: { icon: FileCode, color: 'text-yellow-500' },
		// Styles
		css: { icon: FileCode, color: 'text-blue-500' },
		scss: { icon: FileCode, color: 'text-blue-500' },
		// PHP
		php: { icon: FileCode, color: 'text-purple-500' },
		// Data formats
		json: { icon: FileJson, color: 'text-muted-foreground' },
		xml: { icon: FileJson, color: 'text-muted-foreground' },
		yml: { icon: FileJson, color: 'text-muted-foreground' },
		yaml: { icon: FileJson, color: 'text-muted-foreground' },
		// Text / Markdown
		md: { icon: FileText, color: 'text-muted-foreground' },
		txt: { icon: FileText, color: 'text-muted-foreground' },
		// Images
		jpg: { icon: Image, color: 'text-green-500' },
		jpeg: { icon: Image, color: 'text-green-500' },
		png: { icon: Image, color: 'text-green-500' },
		gif: { icon: Image, color: 'text-green-500' },
		svg: { icon: Image, color: 'text-green-500' },
		webp: { icon: Image, color: 'text-green-500' },
		// Archives
		zip: { icon: Archive, color: 'text-muted-foreground' },
		tar: { icon: Archive, color: 'text-muted-foreground' },
		gz: { icon: Archive, color: 'text-muted-foreground' },
		rar: { icon: Archive, color: 'text-muted-foreground' },
		// PDF
		pdf: { icon: FileText, color: 'text-red-500' }
	};

	let resolved = $derived.by(() => {
		if (is_dir) {
			return { icon: FolderOpen, color: 'text-amber-500' };
		}
		const ext = name.split('.').pop()?.toLowerCase() ?? '';
		return extensionMap[ext] ?? { icon: File, color: 'text-muted-foreground' };
	});

	// Alias for Svelte 5 dynamic component syntax
	let ResolvedIcon = $derived(resolved.icon);
</script>

<ResolvedIcon class={cn('h-4 w-4', resolved.color, className)} />
