<script lang="ts">
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import {
		FolderSearch,
		Wrench,
		FolderOpen,
		FileText,
		AlertTriangle,
		CheckCircle2,
		Loader2
	} from '@lucide/svelte';
	import {
		emailAdminApi,
		type PermissionScanResult,
		type RepairResult
	} from '$lib/api/email-admin';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Badge } from '$lib/components/ui/badge';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import * as Card from '$lib/components/ui/card';
	import * as Table from '$lib/components/ui/table';

	let scanning = $state(false);
	let repairing = $state(false);
	let scanResult = $state<PermissionScanResult | null>(null);
	let repairResult = $state<RepairResult | null>(null);

	let hasIssues = $derived(scanResult !== null && scanResult.total_issues > 0);

	async function runScan() {
		scanning = true;
		scanResult = null;
		repairResult = null;
		try {
			scanResult = await emailAdminApi.scanPermissions();
			if (scanResult.total_issues === 0) {
				toast.success('All mailbox permissions are correct');
			} else {
				toast.warning(`Found ${scanResult.total_issues} permission issue(s)`);
			}
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to scan permissions');
		} finally {
			scanning = false;
		}
	}

	async function runRepair() {
		repairing = true;
		repairResult = null;
		try {
			repairResult = await emailAdminApi.repairPermissions();
			if (repairResult.errors.length === 0) {
				toast.success(`Fixed ${repairResult.fixed_count} permission issue(s)`);
			} else {
				toast.warning(
					`Fixed ${repairResult.fixed_count} issue(s) with ${repairResult.errors.length} error(s)`
				);
			}
			// Re-scan to update the table
			scanResult = await emailAdminApi.scanPermissions();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to repair permissions');
		} finally {
			repairing = false;
		}
	}
</script>

<svelte:head>
	<title>Mailbox Repair - Amira Solo</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Mailbox Repair"
		description="Scan and fix mailbox file and directory permissions."
	>
		{#snippet actions()}
			<div class="flex items-center gap-2">
				<Button onclick={runScan} disabled={scanning || repairing}>
					{#if scanning}
						<Loader2 class="mr-1.5 h-4 w-4 animate-spin" />
						Scanning...
					{:else}
						<FolderSearch class="mr-1.5 h-4 w-4" />
						Scan Permissions
					{/if}
				</Button>
				<Button
					variant="destructive"
					onclick={runRepair}
					disabled={repairing || scanning || !hasIssues}
				>
					{#if repairing}
						<Loader2 class="mr-1.5 h-4 w-4 animate-spin" />
						Repairing...
					{:else}
						<Wrench class="mr-1.5 h-4 w-4" />
						Repair All
					{/if}
				</Button>
			</div>
		{/snippet}
	</PageHeader>

	{#if scanning}
		<div class="grid gap-4 sm:grid-cols-3">
			{#each Array(3) as _, i (i)}
				<Skeleton class="h-24 w-full" />
			{/each}
		</div>
		<Skeleton class="h-48 w-full" />
	{:else if scanResult}
		<!-- Summary Cards -->
		<div class="grid gap-4 sm:grid-cols-3">
			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-primary/10 p-2">
						<FolderOpen class="h-5 w-5 text-primary" />
					</div>
					<div>
						<p class="text-2xl font-bold">{scanResult.dirs_scanned}</p>
						<p class="text-sm text-muted-foreground">Dirs Scanned</p>
					</div>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg bg-blue-500/10 p-2">
						<FileText class="h-5 w-5 text-blue-500" />
					</div>
					<div>
						<p class="text-2xl font-bold">{scanResult.files_scanned}</p>
						<p class="text-sm text-muted-foreground">Files Scanned</p>
					</div>
				</Card.Content>
			</Card.Root>

			<Card.Root>
				<Card.Content class="flex items-center gap-3">
					<div class="rounded-lg {scanResult.total_issues > 0 ? 'bg-red-500/10' : 'bg-emerald-500/10'} p-2">
						{#if scanResult.total_issues > 0}
							<AlertTriangle class="h-5 w-5 text-red-500" />
						{:else}
							<CheckCircle2 class="h-5 w-5 text-emerald-500" />
						{/if}
					</div>
					<div>
						<p class="text-2xl font-bold">{scanResult.total_issues}</p>
						<p class="text-sm text-muted-foreground">Total Issues</p>
					</div>
				</Card.Content>
			</Card.Root>
		</div>

		<!-- Issues Table or Success Message -->
		{#if scanResult.total_issues === 0}
			<Card.Root>
				<Card.Content class="flex flex-col items-center justify-center py-12 text-center">
					<div class="mb-4 rounded-full bg-emerald-500/10 p-4">
						<CheckCircle2 class="h-8 w-8 text-emerald-500" />
					</div>
					<h3 class="text-lg font-medium">All permissions are correct</h3>
					<p class="mt-1 text-sm text-muted-foreground">
						No mailbox permission issues were found. All directories and files have the expected
						ownership and mode.
					</p>
				</Card.Content>
			</Card.Root>
		{:else}
			<Card.Root>
				<Card.Header>
					<Card.Title class="flex items-center gap-2">
						<AlertTriangle class="h-5 w-5 text-amber-500" />
						Permission Issues
					</Card.Title>
					<Card.Description>
						{scanResult.total_issues} issue{scanResult.total_issues !== 1 ? 's' : ''} found.
						Click "Repair All" to fix them automatically.
					</Card.Description>
				</Card.Header>
				<Card.Content>
					<div class="rounded-md border overflow-x-auto">
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>Path</Table.Head>
									<Table.Head>Issue Type</Table.Head>
									<Table.Head>Expected</Table.Head>
									<Table.Head>Actual</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each scanResult.issues as issue, i (i)}
									<Table.Row>
										<Table.Cell class="font-mono text-sm max-w-xs truncate">
											{issue.path}
										</Table.Cell>
										<Table.Cell>
											<Badge variant="secondary">{issue.issue_type}</Badge>
										</Table.Cell>
										<Table.Cell class="font-mono text-sm text-emerald-600 dark:text-emerald-400">
											{issue.expected}
										</Table.Cell>
										<Table.Cell class="font-mono text-sm text-red-600 dark:text-red-400">
											{issue.actual}
										</Table.Cell>
									</Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					</div>
				</Card.Content>
			</Card.Root>
		{/if}

		<!-- Repair Results -->
		{#if repairResult}
			<Card.Root>
				<Card.Header>
					<Card.Title class="flex items-center gap-2">
						<Wrench class="h-5 w-5" />
						Repair Results
					</Card.Title>
				</Card.Header>
				<Card.Content>
					<div class="space-y-4">
						<div class="flex items-center gap-3">
							<div class="rounded-lg bg-emerald-500/10 p-2">
								<CheckCircle2 class="h-5 w-5 text-emerald-500" />
							</div>
							<div>
								<p class="text-lg font-semibold">{repairResult.fixed_count} fixed</p>
								<p class="text-sm text-muted-foreground">
									Permission issues successfully repaired
								</p>
							</div>
						</div>

						{#if repairResult.errors.length > 0}
							<div class="space-y-2">
								<p class="text-sm font-medium text-destructive">
									{repairResult.errors.length} error{repairResult.errors.length !== 1 ? 's' : ''}
									occurred during repair:
								</p>
								<div class="rounded-md border border-destructive/30 bg-destructive/5 p-3">
									{#each repairResult.errors as error}
										<p class="text-sm text-destructive font-mono">{error}</p>
									{/each}
								</div>
							</div>
						{/if}
					</div>
				</Card.Content>
			</Card.Root>
		{/if}
	{:else}
		<!-- Initial state - no scan run yet -->
		<Card.Root>
			<Card.Content class="flex flex-col items-center justify-center py-12 text-center">
				<div class="mb-4 rounded-full bg-muted p-4">
					<FolderSearch class="h-8 w-8 text-muted-foreground" />
				</div>
				<h3 class="text-lg font-medium">Scan mailbox permissions</h3>
				<p class="mt-1 text-sm text-muted-foreground">
					Click "Scan Permissions" to check all mailbox directories and files for incorrect
					ownership or permissions.
				</p>
			</Card.Content>
		</Card.Root>
	{/if}
</div>
