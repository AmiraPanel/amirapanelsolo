// Which Amira Solo edition this panel was built as.
//
// `PUBLIC_AMIRA_EDITION=community npm run build` builds the AGPLv3 Community
// edition: the Solo Full pages are hidden and their backend routes do not
// exist (the backend is built with `--no-default-features`). The default
// build is Solo Full.

export type Edition = 'full' | 'community';

export const EDITION: Edition = __AMIRA_EDITION__;
export const IS_COMMUNITY = EDITION === 'community';

/**
 * Source of the Community edition. AGPLv3 section 13: users who reach the
 * panel over a network must be offered its source, so Community panels link
 * here.
 */
export const SOURCE_URL = 'https://github.com/AmiraPanel/amirapanelsolo';

/** Where to get Solo Full. */
export const UPGRADE_URL = 'https://amirapanel.com/pricing';

/** Panel pages that exist only in Solo Full. */
export const FULL_ONLY_PATHS = [
	'/email/marketing',
	'/backups/destinations',
	'/admin/email/ip-pool',
	'/admin/cpanel-import',
	'/admin/cpanel-export',
	'/admin/security/bot-protection',
	'/wordpress/security',
	'/admin/ai-guard',
	'/admin/security/ai-actions',
	'/admin/email/miramail'
];

/** Solo Full feature (as `GET /license/features` names it) behind each page. */
export const FULL_ONLY_FEATURE: Record<string, string> = {
	'/email/marketing': 'email_marketing',
	'/backups/destinations': 'remote_backups',
	'/admin/email/ip-pool': 'email_ip_pool',
	'/admin/cpanel-import': 'cpanel_import',
	'/admin/cpanel-export': 'cpanel_import',
	'/admin/security/bot-protection': 'bot_protection',
	'/wordpress/security': 'wordpress_toolkit',
	'/admin/ai-guard': 'ai_guard',
	'/admin/security/ai-actions': 'ai_guard'
	// '/admin/email/miramail' is NOT gated as a whole: with the licence
	// feature gone the admin must still revoke, unshare and unlink. The
	// page itself turns off pairing and adding domains.
};

/** The Solo Full feature a page needs, if any. */
export function fullOnlyFeature(pathname: string): string | null {
	for (const [p, feature] of Object.entries(FULL_ONLY_FEATURE)) {
		if (pathname === p || pathname.startsWith(`${p}/`)) return feature;
	}
	return null;
}

export function isFullOnlyPath(pathname: string): boolean {
	return FULL_ONLY_PATHS.some((p) => pathname === p || pathname.startsWith(`${p}/`));
}

/** What Solo Full adds, for the upgrade page. */
export const FULL_FEATURES = [
	{ title: 'AI automation', detail: 'MCP tools that deploy stores (e-commerce), configure the WAF and bot protection, and run malware and rootkit scans for you.' },
	{ title: 'Email marketing', detail: 'Lists, templates, campaigns and reports from your own server.' },
	{ title: 'Remote backups', detail: 'Copy backups to S3, Backblaze B2, Google Cloud Storage, Google Drive or SFTP.' },
	{ title: 'Email IP pool', detail: 'Send from several IPs with RBL monitoring, automatic failover and warm-up.' },
	{ title: 'AI assistant', detail: 'A chat assistant inside the panel that explains and fixes problems.' },
	{ title: 'Bot Protection', detail: 'See which bots visit each website and what they do, stop scraping and attacks with one click, Auto-protect with trap URLs, and limits on outgoing connections.' },
	{ title: 'WordPress Security & Toolkit', detail: 'A daily scan of every WordPress site with alerts, known plugin vulnerabilities (Wordfence), break-in checks (planted admins, backdoors) with one-click cleanup, bulk fixes, clone to staging, copy data and per-site backups.' },
	{ title: 'AI Security Guard', detail: 'Stops a running web shell, miner or mailbox takeover within seconds (time-limited and undoable), asks you before anything that cannot be undone, and an optional AI investigator explains each incident in plain words. Nothing is sent to AmiraTech.' },
	{ title: 'Import from cPanel', detail: 'Move a cPanel account here: domains, files, databases, mailboxes with their passwords, SSL, DNS and cron jobs.' }
];
