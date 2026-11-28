import { test, expect } from './fixtures';

test.describe('FTP Accounts', () => {
	test('loads FTP page', async ({ authenticatedPage: page }) => {
		await page.goto('/ftp');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /FTP/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows account list or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/ftp');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/no ftp|no account/i).isVisible().catch(() => false);
		expect(hasTable || hasEmpty).toBeTruthy();
	});

	test('has create FTP account button', async ({ authenticatedPage: page }) => {
		await page.goto('/ftp');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasBtn = await page.getByRole('button', { name: /create|add|new/i }).first().isVisible().catch(() => false);
		expect(hasBtn).toBeTruthy();
	});

	test('opens create dialog with fields', async ({ authenticatedPage: page }) => {
		await page.goto('/ftp');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const createBtn = page.getByRole('button', { name: /create|add|new/i }).first();
		const hasBtn = await createBtn.isVisible().catch(() => false);
		if (hasBtn) {
			await createBtn.click();
			await page.waitForTimeout(500);
			const dialog = page.locator('[role="dialog"]');
			await expect(dialog).toBeVisible();
			const hasUsername = await dialog.getByLabel(/username|user/i).first().isVisible().catch(() => false);
			const hasPassword = await dialog.getByLabel(/password/i).first().isVisible().catch(() => false);
			expect(hasUsername || hasPassword).toBeTruthy();
		} else {
			test.skip(true, 'No create button found');
		}
	});
});
