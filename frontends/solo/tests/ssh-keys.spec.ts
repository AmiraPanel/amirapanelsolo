import { test, expect } from './fixtures';

test.describe('SSH Keys', () => {
	test('loads SSH keys page', async ({ authenticatedPage: page }) => {
		await page.goto('/ssh-keys');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /SSH/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows key list or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/ssh-keys');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/no ssh|no key/i).isVisible().catch(() => false);
		const hasCards = await page.locator('[class*="card"]').first().isVisible().catch(() => false);
		expect(hasTable || hasEmpty || hasCards).toBeTruthy();
	});

	test('has add key button', async ({ authenticatedPage: page }) => {
		await page.goto('/ssh-keys');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasBtn = await page.getByRole('button', { name: /add|create|import|new/i }).first().isVisible().catch(() => false);
		expect(hasBtn).toBeTruthy();
	});

	test('opens add key dialog', async ({ authenticatedPage: page }) => {
		await page.goto('/ssh-keys');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const addBtn = page.getByRole('button', { name: /add|create|import|new/i }).first();
		const hasBtn = await addBtn.isVisible().catch(() => false);
		if (hasBtn) {
			await addBtn.click();
			await page.waitForTimeout(500);
			const dialog = page.locator('[role="dialog"]');
			await expect(dialog).toBeVisible();
			// Should have a key content textarea or name field
			const hasKeyField = await dialog.getByLabel(/key|public key/i).first().isVisible().catch(() => false);
			const hasNameField = await dialog.getByLabel(/name|label/i).first().isVisible().catch(() => false);
			const hasTextarea = await dialog.locator('textarea').first().isVisible().catch(() => false);
			expect(hasKeyField || hasNameField || hasTextarea).toBeTruthy();
		} else {
			test.skip(true, 'No add key button found');
		}
	});
});
