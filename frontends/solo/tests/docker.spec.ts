import { test, expect } from './fixtures';

test.describe('Docker', () => {
	test('loads docker page', async ({ authenticatedPage: page }) => {
		await page.goto('/docker');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /Docker/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows container list or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/docker');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/no (docker )?container/i).first().isVisible().catch(() => false);
		const hasCards = await page.locator('[class*="card"]').first().isVisible().catch(() => false);
		expect(hasTable || hasEmpty || hasCards).toBeTruthy();
	});

	test('has create container button', async ({ authenticatedPage: page }) => {
		await page.goto('/docker');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasBtn = await page.getByRole('button', { name: /create|deploy|new/i }).first().isVisible().catch(() => false);
		expect(hasBtn).toBeTruthy();
	});

	test('opens create container dialog', async ({ authenticatedPage: page }) => {
		await page.goto('/docker');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const createBtn = page.getByRole('button', { name: /create|deploy|new/i }).first();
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

	test('loads credentials page', async ({ authenticatedPage: page }) => {
		await page.goto('/docker/credentials');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasHeading = await page.getByText(/credential|registry/i).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('credentials page shows list or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/docker/credentials');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/no (git )?credential|no registry/i).first().isVisible().catch(() => false);
		const hasCards = await page.locator('[class*="card"]').first().isVisible().catch(() => false);
		expect(hasTable || hasEmpty || hasCards).toBeTruthy();
	});
});
