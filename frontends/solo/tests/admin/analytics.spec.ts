import { test, expect } from '../fixtures';

test.describe('Admin Analytics', () => {
	test('loads analytics page', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/analytics');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /Analytics/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows dashboard charts or stats', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/analytics');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(3000);
		const hasCanvas = await page.locator('canvas').first().isVisible().catch(() => false);
		const hasSvg = await page.locator('svg').first().isVisible().catch(() => false);
		const hasCards = await page.locator('[class*="card"]').first().isVisible().catch(() => false);
		const hasStats = await page.getByText(/total|count|visitor|request/i).first().isVisible().catch(() => false);
		expect(hasCanvas || hasSvg || hasCards || hasStats).toBeTruthy();
	});
});
