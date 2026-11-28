<script lang="ts">
	import { Badge } from '$lib/components/ui/badge';

	let { status, class: className = '' }: { status: string; class?: string } = $props();

	const variants: Record<string, { variant: 'default' | 'secondary' | 'destructive' | 'outline'; label: string }> = {
		active: { variant: 'default', label: 'Active' },
		suspended: { variant: 'destructive', label: 'Suspended' },
		pending: { variant: 'secondary', label: 'Pending' },
		inactive: { variant: 'outline', label: 'Inactive' },
		main: { variant: 'default', label: 'Main' },
		addon: { variant: 'secondary', label: 'Addon' },
		subdomain: { variant: 'outline', label: 'Subdomain' },
		alias: { variant: 'outline', label: 'Alias' },
		// Migration statuses
		completed: { variant: 'default', label: 'Completed' },
		completed_partial: { variant: 'secondary', label: 'Partial' },
		failed: { variant: 'destructive', label: 'Failed' },
		cancelled: { variant: 'destructive', label: 'Cancelled' },
		importing: { variant: 'default', label: 'Importing' },
		preview_ready: { variant: 'secondary', label: 'Ready' },
		downloading: { variant: 'outline', label: 'Downloading' },
		extracting: { variant: 'outline', label: 'Extracting' },
		uploading: { variant: 'outline', label: 'Uploading' }
	};

	function capitalize(s: string): string {
		return s.replace(/[_-]/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
	}

	let config = $derived(
		variants[status] ?? { variant: 'outline' as const, label: capitalize(status) }
	);
</script>

<Badge variant={config.variant} class={className}>{config.label}</Badge>
