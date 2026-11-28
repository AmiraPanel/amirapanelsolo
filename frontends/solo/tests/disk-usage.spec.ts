import { test, expect } from './fixtures';

test.describe('Disk Usage', () => {
	test('loads disk usage page', async ({ authenticatedPage: page }) => {
		await page.goto('/disk-usage');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /Disk/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows usage stats', async ({ authenticatedPage: page }) => {
		await page.goto('/disk-usage');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(3000);
		// Should show some usage numbers (bytes, MB, GB, %)
		const hasUsage = await page.locator('main').getByText(/MB|GB|TB|%|used/i).first().isVisible().catch(() => false);
		expect(hasUsage).toBeTruthy();
	});

	test('shows directory breakdown', async ({ authenticatedPage: page }) => {
		await page.goto('/disk-usage');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(3000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasChart = await page.locator('canvas, svg').first().isVisible().catch(() => false);
		const hasBreakdown = await page.getByText(/director|folder|path/i).first().isVisible().catch(() => false);
		expect(hasTable || hasChart || hasBreakdown).toBeTruthy();
	});
});
