import { test, expect, selectFirstDomain } from './fixtures';

test.describe('Apps', () => {
	test('loads apps page', async ({ authenticatedPage: page }) => {
		await page.goto('/apps');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /App/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows app list or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/apps');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/no app|no application/i).isVisible().catch(() => false);
		const hasCards = await page.locator('[class*="card"]').first().isVisible().catch(() => false);
		const hasSelectDomain = await page.getByText(/select a domain/i).first().isVisible().catch(() => false);
		expect(hasTable || hasEmpty || hasCards || hasSelectDomain).toBeTruthy();
	});

	test('has deploy button', async ({ authenticatedPage: page }) => {
		await page.goto('/apps');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		// The deploy action only appears once a domain is selected.
		const selector = page.getByRole('combobox').first();
		if (await selector.isVisible().catch(() => false)) {
			await selector.click();
			await page.getByRole('option').first().click().catch(() => undefined);
			await page.waitForTimeout(1500);
		}
		const hasBtn = await page.getByRole('button', { name: /deploy|create|add|new/i }).first().isVisible().catch(() => false);
		const hasSelectDomain = await page.getByText(/select a domain/i).first().isVisible().catch(() => false);
		expect(hasBtn || hasSelectDomain).toBeTruthy();
	});

	test('opens deploy dialog', async ({ authenticatedPage: page }) => {
		await page.goto('/apps');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		// The page is gated behind a domain picker.
		test.skip(!(await selectFirstDomain(page)), 'No domains on this instance');
		const deployBtn = page.getByRole('button', { name: /deploy|create|add|new/i }).first();
		const hasBtn = await deployBtn.isVisible().catch(() => false);
		if (hasBtn) {
			await deployBtn.click();
			await page.waitForTimeout(500);
			const dialog = page.locator('[role="dialog"]');
			await expect(dialog).toBeVisible();
		} else {
			test.skip(true, 'No deploy button found');
		}
	});

	test('navigates to app detail page if apps exist', async ({ authenticatedPage: page }) => {
		await page.goto('/apps');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);

		test.skip(!(await selectFirstDomain(page)), 'No domains on this instance');
		// App names are plain cells that open the app's page.
		const appLink = page.locator('table tbody tr td:first-child').first();
		const hasLink = await appLink.isVisible().catch(() => false);
		if (hasLink) {
			await appLink.click();
			await page.waitForLoadState('domcontentloaded');
			await page.waitForTimeout(2000);
			// App detail page should show app info
			const hasDetail = await page.getByText(/status|running|stopped|port|log|restart/i).first().isVisible().catch(() => false);
			expect(hasDetail).toBeTruthy();
		} else {
			test.skip(true, 'No apps available to navigate to detail page');
		}
	});
});
