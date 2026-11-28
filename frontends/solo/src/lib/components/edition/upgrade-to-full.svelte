<script lang="ts">
	import PageHeader from '$lib/components/common/page-header.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import * as Card from '$lib/components/ui/card';
	import { Check, ExternalLink, Sparkles } from '@lucide/svelte';
	import { FULL_FEATURES, UPGRADE_URL } from '$lib/edition';
</script>

<div class="space-y-6">
	<PageHeader
		title="Upgrade to Solo Full"
		description="You are running Amira Solo Community, the free and open-source edition."
	/>

	<Card.Root>
		<Card.Header>
			<div class="flex flex-wrap items-center gap-2">
				<Card.Title>Amira Solo Community</Card.Title>
				<Badge variant="secondary">GNU AGPLv3</Badge>
			</div>
			<Card.Description>
				The whole panel: websites, apps, Docker, databases, DNS, SSL, email hosting, WordPress,
				security scans, local backups, monitoring, Cloudflare Tunnel and Access, and the core MCP
				tools for AI management. No domain limits and no license key.
			</Card.Description>
		</Card.Header>
	</Card.Root>

	<Card.Root>
		<Card.Header>
			<div class="flex items-center gap-2">
				<Sparkles class="h-5 w-5 text-primary" />
				<Card.Title>What Solo Full adds</Card.Title>
			</div>
			<Card.Description>
				Solo Full is a separate build with a license key. Installing it keeps all your sites, mail
				and settings.
			</Card.Description>
		</Card.Header>
		<Card.Content>
			<ul class="space-y-3">
				{#each FULL_FEATURES as feature (feature.title)}
					<li class="flex gap-3">
						<Check class="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
						<div>
							<p class="font-medium">{feature.title}</p>
							<p class="text-sm text-muted-foreground">{feature.detail}</p>
						</div>
					</li>
				{/each}
			</ul>
		</Card.Content>
		<Card.Footer>
			<Button href={UPGRADE_URL} target="_blank" rel="noopener noreferrer">
				See Solo Full plans
				<ExternalLink class="ml-2 h-4 w-4" />
			</Button>
		</Card.Footer>
	</Card.Root>
</div>
