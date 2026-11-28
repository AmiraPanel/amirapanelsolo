import { test, expect } from '../fixtures';

test.describe('Admin - SSL', () => {
	test('loads SSL page', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/ssl');
		await expect(page.getByRole('heading', { name: 'SSL Certificates', exact: true })).toBeVisible();
	});

	test('shows SSL certificates or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/ssl');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasEmpty = await page.getByText('No SSL certificates').isVisible().catch(() => false);
		expect(hasTable || hasEmpty).toBeTruthy();
	});
});
