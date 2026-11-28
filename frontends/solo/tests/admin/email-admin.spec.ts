import { test, expect } from '../fixtures';

const emailSubPages = [
	{ path: '/admin/email/troubleshoot', heading: /troubleshoot/i },
	{ path: '/admin/email/spam', heading: /spam/i },
	{ path: '/admin/email/mailbox-repair', heading: /mailbox|repair/i },
	{ path: '/admin/email/ip-pool', heading: /IP Pool/i },
	{ path: '/admin/email/logs', heading: /log/i },
	{ path: '/admin/email/domain-filters', heading: /domain filter/i },
	{ path: '/admin/email/sent-summary', heading: /sent|summary/i },
	{ path: '/admin/email/greylisting', heading: /greylist/i },
	{ path: '/admin/email/relayers', heading: /relay/i },
	{ path: '/admin/email/statistics', heading: /statistic/i },
	{ path: '/admin/email/queue', heading: /queue/i },
	{ path: '/admin/email/country-filters', heading: /country|filter/i },
	{ path: '/admin/email/dkim', heading: /DKIM/i },
];

test.describe('Admin Email', () => {
	for (const { path, heading } of emailSubPages) {
		test(`loads ${path} with correct heading`, async ({ authenticatedPage: page }) => {
			await page.goto(path);
			await page.waitForLoadState('domcontentloaded');
			await page.waitForTimeout(2000);
			// Must match the specific heading regex for this sub-page
			const hasSpecificContent = await page.locator('main').getByText(heading).first().isVisible().catch(() => false);
			expect(hasSpecificContent).toBeTruthy();
		});
	}

	test('IP pool routes page loads', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/email/ip-pool/routes');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		await expect(page.getByRole('heading', { name: /Domain IP Routing/i })).toBeVisible();
	});
});
