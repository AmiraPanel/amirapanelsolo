import { test, expect } from '../fixtures';

test.describe('Admin - Audit Log', () => {
	test('loads audit log page', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/audit-log');
		await expect(page.getByRole('heading', { name: /audit log/i }).first()).toBeVisible();
	});

	test('shows log entries table', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/audit-log');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		await expect(page.locator('table').first()).toBeVisible();
	});

	test('has pagination or entries', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/audit-log');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasEntries = await page.locator('table tbody tr').count();
		expect(hasEntries).toBeGreaterThan(0);
	});
});
