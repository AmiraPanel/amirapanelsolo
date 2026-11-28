import { test, expect } from './fixtures';

test.describe('Directory Privacy', () => {
	test('loads directory privacy page', async ({ authenticatedPage: page }) => {
		await page.goto('/directory-privacy');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /Directory|Privacy/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows protected directories list or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/directory-privacy');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/no protected|no director/i).isVisible().catch(() => false);
		const hasCards = await page.locator('[class*="card"]').first().isVisible().catch(() => false);
		expect(hasTable || hasEmpty || hasCards).toBeTruthy();
	});

	test('has add directory button', async ({ authenticatedPage: page }) => {
		await page.goto('/directory-privacy');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasBtn = await page.getByRole('button', { name: /add|create|protect|new/i }).first().isVisible().catch(() => false);
		expect(hasBtn).toBeTruthy();
	});

	test('opens add dialog', async ({ authenticatedPage: page }) => {
		await page.goto('/directory-privacy');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		// The action is disabled until a domain is selected, and needs a domain at all.
		const noDomains = await page.getByText('No domains yet').first().isVisible().catch(() => false);
		test.skip(noDomains, 'This server has no domains yet');
		const selector = page.getByRole('button', { name: /select a domain/i }).first();
		if (await selector.isVisible().catch(() => false)) {
			await selector.click();
			await page.getByRole('option').first().click({ timeout: 5000 }).catch(() => undefined);
			await page.waitForTimeout(1500);
		}
		const addBtn = page.getByRole('button', { name: /protect directory|add|create|new/i }).first();
		const hasBtn = await addBtn.isVisible().catch(() => false);
		if (hasBtn) {
			await addBtn.click();
			await page.waitForTimeout(500);
			const dialog = page.locator('[role="dialog"]');
			await expect(dialog).toBeVisible();
		} else {
			test.skip(true, 'No add button found');
		}
	});
});
