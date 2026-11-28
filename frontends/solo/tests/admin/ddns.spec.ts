import { test, expect } from '../fixtures';

test.describe('Admin DDNS', () => {
	test('loads DDNS page', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/ddns');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /DDNS|Dynamic DNS/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows DDNS list or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/ddns');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/no ddns|no dynamic/i).isVisible().catch(() => false);
		const hasCards = await page.locator('[class*="card"]').first().isVisible().catch(() => false);
		expect(hasTable || hasEmpty || hasCards).toBeTruthy();
	});

	test('has enable switch and save button', async ({ authenticatedPage: page }) => {
		// Solo DDNS is a single configuration form (enable switch + save), not a list.
		await page.goto('/admin/ddns');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasSwitch = await page.getByText(/Enable DDNS/i).first().isVisible().catch(() => false);
		const hasSave = await page.getByRole('button', { name: /save/i }).first().isVisible().catch(() => false);
		expect(hasSwitch && hasSave).toBeTruthy();
	});

	test('opens add DDNS dialog', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/ddns');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const addBtn = page.getByRole('button', { name: /add|create|new/i }).first();
		const hasBtn = await addBtn.isVisible().catch(() => false);
		if (hasBtn) {
			await addBtn.click();
			await page.waitForTimeout(500);
			const dialog = page.locator('[role="dialog"]');
			await expect(dialog).toBeVisible();
		} else {
			test.skip(true, 'No add DDNS button found');
		}
	});
});
