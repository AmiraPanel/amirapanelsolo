import { test, expect } from '../fixtures';

const securitySubPages = [
	{ path: '/admin/security', heading: /Security Overview|Security/i },
	{ path: '/admin/security/notifications', heading: /notification/i },
	{ path: '/admin/security/lynis', heading: /lynis|audit/i },
	{ path: '/admin/security/virus-scanner', heading: /virus|scanner|malware/i },
	{ path: '/admin/security/rbl', heading: /RBL|blacklist/i },
	{ path: '/admin/security/waf', heading: /WAF|Web Application Firewall/i },
	{ path: '/admin/security/ip-blocklist', heading: /IP.*Block|Blocklist/i },
	{ path: '/admin/security/db-scanner', heading: /Database.*Scanner|DB Scanner/i },
	{ path: '/admin/security/firewall-logs', heading: /Firewall.*Log/i },
	{ path: '/admin/security/process-monitor', heading: /Process.*Monitor/i },
	{ path: '/admin/security/bot-protection', heading: /Bot.*Protection/i },
	{ path: '/admin/security/rootkit', heading: /Rootkit/i },
];

test.describe('Admin Security', () => {
	for (const { path, heading } of securitySubPages) {
		test(`loads ${path} with correct heading`, async ({ authenticatedPage: page }) => {
			await page.goto(path);
			await page.waitForLoadState('domcontentloaded');
			await page.waitForTimeout(2000);
			// Must match the specific heading regex for this sub-page
			const hasSpecificContent = await page.getByText(heading).first().isVisible().catch(() => false);
			expect(hasSpecificContent).toBeTruthy();
		});
	}
});
