import { test, expect } from '../fixtures';

test.describe('Admin Cache', () => {
	test('loads cache page', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/cache');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /Cache/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows cache status', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/cache');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasStatus = await page.getByText(/status|active|enabled|disabled|hit|miss/i).first().isVisible().catch(() => false);
		const hasCards = await page.locator('[class*="card"]').first().isVisible().catch(() => false);
		expect(hasStatus || hasCards).toBeTruthy();
	});

	test('has flush cache button', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/cache');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasBtn = await page.getByRole('button', { name: /flush|clear|purge/i }).first().isVisible().catch(() => false);
		expect(hasBtn).toBeTruthy();
	});
});
