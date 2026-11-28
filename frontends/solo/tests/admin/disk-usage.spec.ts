import { test, expect } from '../fixtures';

test.describe('Admin Disk Usage', () => {
	test('loads admin disk usage page', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/disk-usage');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /Disk/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows usage stats', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/disk-usage');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(3000);
		const hasUsage = await page.locator('main').getByText(/MB|GB|TB|%|used/i).first().isVisible().catch(() => false);
		expect(hasUsage).toBeTruthy();
	});

	test('shows per-account breakdown', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/disk-usage');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(3000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasCards = await page.locator('[class*="card"]').first().isVisible().catch(() => false);
		const hasBreakdown = await page.getByText(/account|user|directory/i).first().isVisible().catch(() => false);
		expect(hasTable || hasCards || hasBreakdown).toBeTruthy();
	});
});
