<script lang="ts">
	import { Checkbox } from '$lib/components/ui/checkbox';
	import { Label } from '$lib/components/ui/label';
	import { Switch } from '$lib/components/ui/switch';

	let {
		selected = $bindable<string[]>([]),
		dbType = 'mysql'
	}: {
		selected?: string[];
		dbType?: string;
	} = $props();

	const MYSQL_PRIVILEGE_GROUPS = [
		{
			label: 'Data',
			privileges: ['SELECT', 'INSERT', 'UPDATE', 'DELETE']
		},
		{
			label: 'Structure',
			privileges: ['CREATE', 'DROP', 'ALTER', 'INDEX']
		},
		{
			label: 'Admin',
			privileges: ['LOCK TABLES', 'CREATE TEMPORARY TABLES', 'REFERENCES']
		},
		{
			label: 'Routines',
			privileges: ['CREATE ROUTINE', 'ALTER ROUTINE', 'EXECUTE']
		},
		{
			label: 'Views',
			privileges: ['CREATE VIEW', 'SHOW VIEW']
		},
		{
			label: 'Events',
			privileges: ['EVENT', 'TRIGGER']
		}
	];

	const PG_PRIVILEGE_GROUPS = [
		{
			label: 'Data',
			privileges: ['SELECT', 'INSERT', 'UPDATE', 'DELETE']
		},
		{
			label: 'Schema',
			privileges: ['CREATE', 'USAGE', 'TRIGGER', 'REFERENCES']
		},
		{
			label: 'Access',
			privileges: ['CONNECT', 'TEMPORARY']
		}
	];

	let privilegeGroups = $derived(
		dbType === 'postgresql' ? PG_PRIVILEGE_GROUPS : MYSQL_PRIVILEGE_GROUPS
	);

	let allPrivileges = $derived(
		privilegeGroups.flatMap((g) => g.privileges)
	);

	let isAllSelected = $derived(
		selected.includes('ALL PRIVILEGES') || allPrivileges.every((p) => selected.includes(p))
	);

	function toggleAll(checked: boolean) {
		if (checked) {
			selected = ['ALL PRIVILEGES'];
		} else {
			selected = [];
		}
	}

	function togglePrivilege(priv: string, checked: boolean) {
		// Remove ALL PRIVILEGES if toggling individual
		let newSelected = selected.filter((p) => p !== 'ALL PRIVILEGES');
		if (checked) {
			if (!newSelected.includes(priv)) {
				newSelected = [...newSelected, priv];
			}
		} else {
			newSelected = newSelected.filter((p) => p !== priv);
		}
		// If all individual privs are now selected, collapse to ALL PRIVILEGES
		if (allPrivileges.every((p) => newSelected.includes(p))) {
			selected = ['ALL PRIVILEGES'];
		} else {
			selected = newSelected;
		}
	}

	function isChecked(priv: string): boolean {
		return selected.includes('ALL PRIVILEGES') || selected.includes(priv);
	}
</script>

<div class="space-y-4">
	<!-- ALL PRIVILEGES toggle -->
	<div class="flex items-center gap-3 rounded-md border p-3 bg-muted/50">
		<Switch
			checked={isAllSelected}
			onCheckedChange={toggleAll}
		/>
		<Label class="font-semibold cursor-pointer">ALL PRIVILEGES</Label>
	</div>

	<!-- Granular privileges grouped -->
	{#if !selected.includes('ALL PRIVILEGES')}
		<div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
			{#each privilegeGroups as group}
				<div class="space-y-2 rounded-md border p-3">
					<p class="text-xs font-semibold uppercase text-muted-foreground tracking-wide">
						{group.label}
					</p>
					{#each group.privileges as priv}
						<div class="flex items-center gap-2">
							<Checkbox
								checked={isChecked(priv)}
								onCheckedChange={(checked) => togglePrivilege(priv, !!checked)}
							/>
							<Label class="text-sm font-normal cursor-pointer">{priv}</Label>
						</div>
					{/each}
				</div>
			{/each}
		</div>
	{/if}
</div>
