import { test, expect } from './fixtures';

test.describe('Backups', () => {
	test('loads backups page', async ({ authenticatedPage: page }) => {
		await page.goto('/backups');
		await expect(page.getByRole('heading', { name: 'Backups', exact: true })).toBeVisible();
	});

	test('shows backup list or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/backups');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/no backup/i).first().isVisible().catch(() => false);
		expect(hasTable || hasEmpty).toBeTruthy();
	});

	test('has create backup button', async ({ authenticatedPage: page }) => {
		await page.goto('/backups');
		await expect(page.getByRole('button', { name: /create backup/i }).first()).toBeVisible();
	});

	test('shows backup schedules section', async ({ authenticatedPage: page }) => {
		await page.goto('/backups');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		await expect(page.getByText('Backup Schedules', { exact: true })).toBeVisible();
	});

	test('loads destinations sub-page', async ({ authenticatedPage: page }) => {
		await page.goto('/backups/destinations');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasHeading = await page.getByText(/destination/i).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('destinations page shows list or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/backups/destinations');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasCards = await page.locator('[data-testid]').first().isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/no (backup )?destination/i).first().isVisible().catch(() => false);
		expect(hasTable || hasCards || hasEmpty).toBeTruthy();
	});
});
