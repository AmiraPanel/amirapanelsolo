<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { Save, Loader2 } from '@lucide/svelte';
	import { cloudflareApi } from '$lib/api/cloudflare';
	import type { DdnsConfig } from '$lib/types';
	import { relativeTime } from '$lib/utils/format';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { Switch } from '$lib/components/ui/switch';
	import * as Card from '$lib/components/ui/card';
	import * as Select from '$lib/components/ui/select';

	let loading = $state(true);
	let saving = $state(false);
	let config = $state<DdnsConfig | null>(null);

	// Form state
	let formEnabled = $state(false);
	let formInterval = $state('300');
	let formProvider = $state('ipify');

	onMount(async () => {
		await loadConfig();
	});

	async function loadConfig() {
		loading = true;
		try {
			config = await cloudflareApi.getDdns();
			formEnabled = config.enabled;
			formInterval = String(config.check_interval);
			formProvider = config.provider;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load DDNS config');
		} finally {
			loading = false;
		}
	}

	async function handleSave() {
		saving = true;
		try {
			const interval = parseInt(formInterval) || 300;
			if (interval < 60 || interval > 3600) {
				toast.error('Check interval must be between 60 and 3600 seconds');
				saving = false;
				return;
			}
			config = await cloudflareApi.updateDdns({
				enabled: formEnabled,
				check_interval: interval,
				provider: formProvider
			});
			toast.success('DDNS settings saved');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to save DDNS settings');
		} finally {
			saving = false;
		}
	}
</script>

<PageHeader title="Dynamic DNS (DDNS)" description="Automatically update DNS records when the server IP changes." />

<div class="space-y-6">
	{#if loading}
		<Card.Root>
			<Card.Content>
				<div class="space-y-4">
					<Skeleton class="h-8 w-48" />
					<Skeleton class="h-24 w-full" />
					<Skeleton class="h-10 w-32" />
				</div>
			</Card.Content>
		</Card.Root>
	{:else if config}
		<!-- Status Card -->
		<Card.Root>
			<Card.Header>
				<Card.Title class="text-base">Current Status</Card.Title>
			</Card.Header>
			<Card.Content>
				<div class="grid gap-4 sm:grid-cols-3">
					<div class="space-y-1">
						<p class="text-sm text-muted-foreground">Detected IPv4</p>
						<p class="font-mono text-sm font-medium">
							{config.last_known_ipv4 ?? 'Not yet detected'}
						</p>
					</div>
					<div class="space-y-1">
						<p class="text-sm text-muted-foreground">Last Check</p>
						<p class="text-sm">
							{config.last_check_at ? relativeTime(config.last_check_at) : 'Never'}
						</p>
					</div>
					<div class="space-y-1">
						<p class="text-sm text-muted-foreground">Last IP Change</p>
						<p class="text-sm">
							{config.last_change_at ? relativeTime(config.last_change_at) : 'Never'}
						</p>
					</div>
				</div>
			</Card.Content>
		</Card.Root>

		<!-- Settings Card -->
		<Card.Root>
			<Card.Header>
				<Card.Title class="text-base">Settings</Card.Title>
				<Card.Description>
					When enabled, the daemon periodically checks the server's public IP and updates all matching A records in PowerDNS and Cloudflare.
				</Card.Description>
			</Card.Header>
			<Card.Content>
				<div class="space-y-6">
					<div class="flex items-center gap-3">
						<Switch bind:checked={formEnabled} />
						<Label>Enable DDNS</Label>
						<Badge variant={formEnabled ? 'default' : 'secondary'}>
							{formEnabled ? 'Active' : 'Disabled'}
						</Badge>
					</div>

					<div class="grid gap-4 sm:grid-cols-2 max-w-lg">
						<div class="space-y-2">
							<Label for="interval">Check Interval (seconds)</Label>
							<Input
								id="interval"
								type="number"
								min="60"
								max="3600"
								bind:value={formInterval}
							/>
							<p class="text-xs text-muted-foreground">60-3600 seconds (default: 300)</p>
						</div>

						<div class="space-y-2">
							<Label>IP Detection Provider</Label>
							<Select.Root
								type="single"
								value={formProvider}
								onValueChange={(v) => {
									if (v) formProvider = v;
								}}
							>
								<Select.Trigger>
									{formProvider === 'ipify'
										? 'ipify.org'
										: formProvider === 'ifconfig'
											? 'ifconfig.me'
											: 'icanhazip.com'}
								</Select.Trigger>
								<Select.Content>
									<Select.Item value="ipify">ipify.org</Select.Item>
									<Select.Item value="ifconfig">ifconfig.me</Select.Item>
									<Select.Item value="icanhazip">icanhazip.com</Select.Item>
								</Select.Content>
							</Select.Root>
						</div>
					</div>

					<Button onclick={handleSave} disabled={saving}>
						{#if saving}
							<Loader2 class="mr-2 h-4 w-4 animate-spin" />
						{:else}
							<Save class="mr-2 h-4 w-4" />
						{/if}
						Save Settings
					</Button>
				</div>
			</Card.Content>
		</Card.Root>
	{/if}
</div>
