<script lang="ts">
	import { toast } from 'svelte-sonner';
	import {
		Search,
		CheckCircle2,
		AlertTriangle,
		XCircle,
		Mail,
		Loader2,
		Stethoscope
	} from '@lucide/svelte';
	import { emailAdminApi, type TroubleshootResult } from '$lib/api/email-admin';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import { Label } from '$lib/components/ui/label';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';

	let email = $state('');
	let running = $state(false);
	let result = $state<TroubleshootResult | null>(null);

	async function runDiagnostics() {
		const trimmed = email.trim();
		if (!trimmed) {
			toast.error('Please enter an email address');
			return;
		}
		running = true;
		result = null;
		try {
			result = await emailAdminApi.troubleshoot({ email: trimmed });
			if (result.overall_status === 'pass') {
				toast.success('All checks passed');
			} else if (result.overall_status === 'warn') {
				toast.warning('Some checks have warnings');
			} else {
				toast.error('Some checks failed');
			}
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to run diagnostics');
		} finally {
			running = false;
		}
	}

	function handleKeydown(e: KeyboardEvent) {
		if (e.key === 'Enter') {
			e.preventDefault();
			runDiagnostics();
		}
	}

	function getStatusBadgeVariant(
		status: string
	): 'default' | 'secondary' | 'destructive' | 'outline' {
		switch (status) {
			case 'pass':
				return 'default';
			case 'warn':
				return 'secondary';
			case 'fail':
				return 'destructive';
			default:
				return 'outline';
		}
	}

	function getOverallBadgeClass(status: string): string {
		switch (status) {
			case 'pass':
				return 'bg-emerald-500 text-white hover:bg-emerald-500/90';
			case 'warn':
				return 'bg-amber-500 text-white hover:bg-amber-500/90';
			case 'fail':
				return 'bg-red-500 text-white hover:bg-red-500/90';
			default:
				return '';
		}
	}

	function getOverallLabel(status: string): string {
		switch (status) {
			case 'pass':
				return 'All Checks Passed';
			case 'warn':
				return 'Warnings Found';
			case 'fail':
				return 'Issues Detected';
			default:
				return status;
		}
	}
</script>

<svelte:head>
	<title>Mail Troubleshooter - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Mail Troubleshooter"
		description="Diagnose email delivery issues by running a comprehensive set of checks."
	/>

	<!-- Input Section -->
	<Card.Root>
		<Card.Header>
			<Card.Title class="flex items-center gap-2">
				<Stethoscope class="h-5 w-5" />
				Run Diagnostics
			</Card.Title>
			<Card.Description>
				Enter an email address to check DNS records, mailbox configuration, authentication,
				and delivery path.
			</Card.Description>
		</Card.Header>
		<Card.Content>
			<div class="flex flex-col gap-4 sm:flex-row sm:items-end">
				<div class="space-y-2 flex-1 max-w-md">
					<Label for="diag-email">Email Address</Label>
					<Input
						id="diag-email"
						type="email"
						placeholder="user@example.com"
						bind:value={email}
						onkeydown={handleKeydown}
						disabled={running}
					/>
				</div>
				<Button onclick={runDiagnostics} disabled={running || !email.trim()}>
					{#if running}
						<Loader2 class="mr-1.5 h-4 w-4 animate-spin" />
						Running...
					{:else}
						<Search class="mr-1.5 h-4 w-4" />
						Run Diagnostics
					{/if}
				</Button>
			</div>
		</Card.Content>
	</Card.Root>

	{#if running}
		<div class="space-y-4">
			{#each Array(5) as _, i (i)}
				<Skeleton class="h-20 w-full" />
			{/each}
		</div>
	{:else if result}
		<!-- Overall Status -->
		<Card.Root>
			<Card.Content class="flex items-center justify-between">
				<div class="flex items-center gap-3">
					<div
						class="rounded-lg p-2 {result.overall_status === 'pass'
							? 'bg-emerald-500/10'
							: result.overall_status === 'warn'
								? 'bg-amber-500/10'
								: 'bg-red-500/10'}"
					>
						{#if result.overall_status === 'pass'}
							<CheckCircle2 class="h-6 w-6 text-emerald-500" />
						{:else if result.overall_status === 'warn'}
							<AlertTriangle class="h-6 w-6 text-amber-500" />
						{:else}
							<XCircle class="h-6 w-6 text-red-500" />
						{/if}
					</div>
					<div>
						<p class="font-semibold">Diagnostics for {result.email}</p>
						<p class="text-sm text-muted-foreground">
							{result.checks.length} check{result.checks.length !== 1 ? 's' : ''} completed
						</p>
					</div>
				</div>
				<Badge class={getOverallBadgeClass(result.overall_status)}>
					{getOverallLabel(result.overall_status)}
				</Badge>
			</Card.Content>
		</Card.Root>

		<!-- Individual Checks -->
		<div class="space-y-3">
			{#each result.checks as check, i (i)}
				<Card.Root>
					<Card.Content class="flex items-start gap-4">
						<div class="mt-0.5 shrink-0">
							{#if check.status === 'pass'}
								<CheckCircle2 class="h-5 w-5 text-emerald-500" />
							{:else if check.status === 'warn'}
								<AlertTriangle class="h-5 w-5 text-amber-500" />
							{:else}
								<XCircle class="h-5 w-5 text-red-500" />
							{/if}
						</div>
						<div class="flex-1 min-w-0">
							<div class="flex items-center gap-2 flex-wrap">
								<p class="font-medium">{check.name}</p>
								<Badge variant={getStatusBadgeVariant(check.status)} class="text-xs">
									{check.status}
								</Badge>
							</div>
							<p class="mt-1 text-sm text-muted-foreground break-words">
								{check.detail}
							</p>
						</div>
					</Card.Content>
				</Card.Root>
			{/each}
		</div>
	{:else}
		<!-- Initial state -->
		<Card.Root>
			<Card.Content class="flex flex-col items-center justify-center py-12 text-center">
				<div class="mb-4 rounded-full bg-muted p-4">
					<Mail class="h-8 w-8 text-muted-foreground" />
				</div>
				<h3 class="text-lg font-medium">Run email diagnostics</h3>
				<p class="mt-1 text-sm text-muted-foreground max-w-md">
					Enter an email address above and click "Run Diagnostics" to check DNS records,
					mailbox existence, DKIM/SPF/DMARC configuration, and delivery path.
				</p>
			</Card.Content>
		</Card.Root>
	{/if}
</div>
