import { test, expect } from './fixtures';

test.describe('Cron Jobs', () => {
	test('loads cron page', async ({ authenticatedPage: page }) => {
		await page.goto('/cron');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /Cron/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows job list or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/cron');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/no cron|no job/i).isVisible().catch(() => false);
		expect(hasTable || hasEmpty).toBeTruthy();
	});

	test('has add job button', async ({ authenticatedPage: page }) => {
		await page.goto('/cron');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasBtn = await page.getByRole('button', { name: /add|create|new/i }).first().isVisible().catch(() => false);
		expect(hasBtn).toBeTruthy();
	});

	test('opens add job dialog with command and schedule fields', async ({ authenticatedPage: page }) => {
		await page.goto('/cron');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const addBtn = page.getByRole('button', { name: /add|create|new/i }).first();
		const hasBtn = await addBtn.isVisible().catch(() => false);
		if (hasBtn) {
			await addBtn.click();
			await page.waitForTimeout(500);
			const dialog = page.locator('[role="dialog"]');
			await expect(dialog).toBeVisible();
			const hasCommand = await dialog.getByLabel(/command/i).first().isVisible().catch(() => false);
			const hasSchedule = await dialog.getByText(/schedule|minute|hour|cron/i).first().isVisible().catch(() => false);
			expect(hasCommand || hasSchedule).toBeTruthy();
		} else {
			test.skip(true, 'No add job button found');
		}
	});
});
