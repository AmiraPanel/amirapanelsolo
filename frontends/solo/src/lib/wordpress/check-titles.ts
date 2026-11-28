// WordPress Security check titles say what a passing site looks like; when
// a check fails, show what is wrong instead ("WordPress core files are
// unmodified" next to a red badge read as a pass). Keyed by check id
// (backend services::wp_toolkit / wp_fleet).
const PROBLEM_TITLES: Record<string, string> = {
	known_vulns: 'A plugin, theme or WordPress itself has a known vulnerability',
	file_edit: 'The file editor in wp-admin is enabled',
	debug: 'Debug mode is on',
	xmlrpc: 'xmlrpc.php is open',
	wp_config_perms: 'wp-config.php can be read by others',
	uploads_php: 'PHP can run in the uploads folder',
	directory_listing: 'Directory listing is on',
	admin_username: 'An administrator is called "admin"',
	core_checksums: 'WordPress core files differ from the official release',
	core_update: 'WordPress is out of date',
	table_prefix: 'Database tables use the default wp_ prefix',
	planted_admins: 'Administrator accounts look planted by an attacker',
	backdoor_files: 'Backdoor files were found',
	wp2shell_core: 'This WordPress version is affected by wp2shell',
	plugin_checksums: 'Plugin files differ from the official release',
	file_changes: 'PHP files changed outside an update',
	virtual_patches: 'Virtual patches are not active (the WAF is off)'
};

/** Checks whose fix changes accounts or moves files: asked for one by one,
 * after a confirmation, never part of "Fix all". */
export const CONFIRM_FIRST: Record<string, { title: string; text: string; action: string }> = {
	planted_admins: {
		title: 'Remove the administrator role?',
		text: 'Registration timing alone does not prove an attack. Confirm that every listed account is unauthorized before continuing. The accounts listed under this check lose the administrator role. They are not deleted and their posts stay. If one of them is a real colleague, give the role back under Users in wp-admin. The last real administrator is never touched.',
		action: 'Remove role'
	},
	backdoor_files: {
		title: 'Move these files to quarantine?',
		text: 'A PHP file in uploads is not necessarily malware. Review every listed file before continuing. The files and plugins listed under this check are moved out of the site into the quarantine (Security → Quarantine), where they can be restored. Nothing is deleted. Files inside a theme or plugin are replaced by an empty stub so the site keeps loading.',
		action: 'Quarantine'
	},
	wp2shell_core: {
		title: 'Update WordPress core?',
		text: 'Installs the minor WordPress update that fixes wp2shell (6.8.6, 6.9.5 or 7.0.2). Back up the site first if it has no recent backup. A site running an affected version may already have been entered: check the two checks about administrators and backdoor files afterwards.',
		action: 'Update core'
	}
};

export function checkTitle(check: { id: string; title: string; status: string }): string {
	if (check.status === 'warning') {
		if (check.id === 'planted_admins') return 'Administrator accounts need review';
		if (check.id === 'backdoor_files') return 'PHP files need review';
		if (check.id === 'core_checksums') return 'WordPress core verification needs review';
	}
	return check.status === 'ok' ? check.title : (PROBLEM_TITLES[check.id] ?? check.title);
}
