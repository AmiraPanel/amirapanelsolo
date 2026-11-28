import { test, expect } from './fixtures';

test.describe('DNS', () => {
	test('loads DNS page', async ({ authenticatedPage: page }) => {
		await page.goto('/dns');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /DNS/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows zone list or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/dns');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/no zone|no dns|no record/i).isVisible().catch(() => false);
		const hasCards = await page.locator('[class*="card"]').first().isVisible().catch(() => false);
		expect(hasTable || hasEmpty || hasCards).toBeTruthy();
	});

	test('has add record button', async ({ authenticatedPage: page }) => {
		await page.goto('/dns');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasBtn = await page.getByRole('button', { name: /add record|add zone|create/i }).first().isVisible().catch(() => false);
		expect(hasBtn).toBeTruthy();
	});

	test('opens add record dialog with type selection', async ({ authenticatedPage: page }) => {
		await page.goto('/dns');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		// Exact match: the collapsible zone card is itself a button whose name contains 'Add Record'.
		const addBtn = page.getByRole('button', { name: 'Add Record', exact: true }).first();
		const hasBtn = await addBtn.isVisible().catch(() => false);
		if (hasBtn) {
			await addBtn.click();
			await page.waitForTimeout(500);
			const dialog = page.locator('[role="dialog"]');
			await expect(dialog).toBeVisible();
			// Should have record type options (A, AAAA, CNAME, MX, TXT, etc.)
			const hasType = await dialog.getByText(/type|A|CNAME|MX/i).first().isVisible().catch(() => false);
			expect(hasType).toBeTruthy();
		} else {
			test.skip(true, 'No add record button found');
		}
	});
});
