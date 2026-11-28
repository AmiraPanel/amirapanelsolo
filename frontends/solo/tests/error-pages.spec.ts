import { test, expect } from './fixtures';

test.describe('Error Pages', () => {
	test('loads error pages page', async ({ authenticatedPage: page }) => {
		await page.goto('/error-pages');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /Error/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows custom error page list', async ({ authenticatedPage: page }) => {
		await page.goto('/error-pages');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		// Should show error codes (403, 404, 500, etc.)
		const has404 = await page.getByText(/404/).first().isVisible().catch(() => false);
		const has500 = await page.getByText(/500/).first().isVisible().catch(() => false);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasCards = await page.locator('[class*="card"]').first().isVisible().catch(() => false);
		expect(has404 || has500 || hasTable || hasCards).toBeTruthy();
	});

	test('has edit button or link for error pages', async ({ authenticatedPage: page }) => {
		await page.goto('/error-pages');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasEdit = await page.getByRole('button', { name: /edit|customize|configure/i }).first().isVisible().catch(() => false);
		const hasLink = await page.locator('a, button').filter({ hasText: /edit|customize/i }).first().isVisible().catch(() => false);
		expect(hasEdit || hasLink).toBeTruthy();
	});
});
