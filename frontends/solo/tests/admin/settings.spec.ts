import { test, expect } from '../fixtures';

test.describe('Admin Settings', () => {
	test('loads settings page', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/settings');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /Settings/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows settings form', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/settings');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasForm = await page.locator('form').first().isVisible().catch(() => false);
		const hasInput = await page.locator('input').first().isVisible().catch(() => false);
		const hasSelect = await page.locator('select, [role="combobox"]').first().isVisible().catch(() => false);
		expect(hasForm || hasInput || hasSelect).toBeTruthy();
	});

	test('shows settings sections', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/settings');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		// Settings page should have labeled sections
		const hasCards = await page.locator('[class*="card"]').count();
		const hasTabs = await page.locator('[role="tab"]').count();
		expect(hasCards + hasTabs).toBeGreaterThan(0);
	});
});
