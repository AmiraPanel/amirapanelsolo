<script lang="ts">
	import { IS_COMMUNITY } from '$lib/edition';
	// Solo Full: the license key. The Community export's counterpart shows
	// what Solo Full adds (UpgradeToFull).
	import LicenseManager from '$lib/components/license/license-manager.svelte';
</script>

<svelte:head>
	<title>{IS_COMMUNITY ? 'Upgrade' : 'License'} - Amira Solo</title>
</svelte:head>

<LicenseManager />
