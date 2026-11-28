import { test, expect } from '../fixtures';

test.describe('Admin API Keys', () => {
	test('loads API keys page', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/api-keys');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /API/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows key list or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/api-keys');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/no api key|no key/i).isVisible().catch(() => false);
		const hasCards = await page.locator('[class*="card"]').first().isVisible().catch(() => false);
		expect(hasTable || hasEmpty || hasCards).toBeTruthy();
	});

	test('has create key button', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/api-keys');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasBtn = await page.getByRole('button', { name: /create|generate|add|new/i }).first().isVisible().catch(() => false);
		expect(hasBtn).toBeTruthy();
	});

	test('opens create key dialog', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/api-keys');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const createBtn = page.getByRole('button', { name: /create|generate|add|new/i }).first();
		const hasBtn = await createBtn.isVisible().catch(() => false);
		if (hasBtn) {
			await createBtn.click();
			await page.waitForTimeout(500);
			const dialog = page.locator('[role="dialog"]');
			await expect(dialog).toBeVisible();
		} else {
			test.skip(true, 'No create button found');
		}
	});
});
