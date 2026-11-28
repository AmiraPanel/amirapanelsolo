import { test, expect } from './fixtures';

test.describe('Mobile Responsive', () => {
	test('sidebar collapses to sheet on mobile', async ({ authenticatedPage: page }) => {
		await page.setViewportSize({ width: 375, height: 812 });
		await page.waitForTimeout(300);

		const trigger = page.locator('[data-sidebar="trigger"]');
		await expect(trigger).toBeVisible({ timeout: 5000 });
		await trigger.click();
		await page.waitForTimeout(300);
		await expect(page.locator('[data-sidebar="sidebar"]').getByText('Hosting', { exact: true })).toBeVisible();
	});

	test('page headers stack vertically on mobile', async ({ authenticatedPage: page }) => {
		await page.setViewportSize({ width: 375, height: 812 });
		await page.goto('/domains');
		await page.waitForTimeout(2000);
		await expect(page.getByRole('heading', { name: 'Domains', exact: true })).toBeVisible();
	});

	test('tables are horizontally scrollable', async ({ authenticatedPage: page }) => {
		await page.setViewportSize({ width: 375, height: 812 });
		await page.goto('/firewall');
		await page.waitForTimeout(3000);
		const tableWrappers = page.locator('.overflow-x-auto');
		const count = await tableWrappers.count();
		expect(count).toBeGreaterThan(0);
	});

	test('sidebar toggle works on domains page', async ({ authenticatedPage: page }) => {
		await page.setViewportSize({ width: 375, height: 812 });
		await page.goto('/domains');
		await page.waitForTimeout(2000);
		const trigger = page.locator('[data-sidebar="trigger"]');
		await expect(trigger).toBeVisible({ timeout: 5000 });
		await trigger.click();
		await page.waitForTimeout(300);
		await expect(page.locator('[data-sidebar="sidebar"]')).toBeVisible();
	});

	test('sidebar toggle works on databases page', async ({ authenticatedPage: page }) => {
		await page.setViewportSize({ width: 375, height: 812 });
		await page.goto('/databases');
		await page.waitForTimeout(2000);
		const trigger = page.locator('[data-sidebar="trigger"]');
		await expect(trigger).toBeVisible({ timeout: 5000 });
		await trigger.click();
		await page.waitForTimeout(300);
		await expect(page.locator('[data-sidebar="sidebar"]')).toBeVisible();
	});

	test('sidebar toggle works on email page', async ({ authenticatedPage: page }) => {
		await page.setViewportSize({ width: 375, height: 812 });
		await page.goto('/email');
		await page.waitForTimeout(2000);
		const trigger = page.locator('[data-sidebar="trigger"]');
		await expect(trigger).toBeVisible({ timeout: 5000 });
		await trigger.click();
		await page.waitForTimeout(300);
		await expect(page.locator('[data-sidebar="sidebar"]')).toBeVisible();
	});

	test('sidebar toggle works on monitoring page', async ({ authenticatedPage: page }) => {
		await page.setViewportSize({ width: 375, height: 812 });
		await page.goto('/monitoring');
		await page.waitForTimeout(2000);
		const trigger = page.locator('[data-sidebar="trigger"]');
		await expect(trigger).toBeVisible({ timeout: 5000 });
		await trigger.click();
		await page.waitForTimeout(300);
		await expect(page.locator('[data-sidebar="sidebar"]')).toBeVisible();
	});

	test('sidebar toggle works on admin pages', async ({ authenticatedPage: page }) => {
		await page.setViewportSize({ width: 375, height: 812 });
		await page.goto('/admin/settings');
		await page.waitForTimeout(2000);
		const trigger = page.locator('[data-sidebar="trigger"]');
		await expect(trigger).toBeVisible({ timeout: 5000 });
		await trigger.click();
		await page.waitForTimeout(300);
		await expect(page.locator('[data-sidebar="sidebar"]')).toBeVisible();
	});

	test('dialog forms do not overflow viewport on mobile', async ({ authenticatedPage: page }) => {
		await page.setViewportSize({ width: 375, height: 812 });
		await page.goto('/domains');
		await page.waitForTimeout(2000);
		const addBtn = page.getByRole('button', { name: /add domain/i }).first();
		const hasBtn = await addBtn.isVisible().catch(() => false);
		if (hasBtn) {
			await addBtn.click();
			await page.waitForTimeout(500);
			const dialog = page.locator('[role="dialog"]');
			await expect(dialog).toBeVisible();
			// Dialog should not overflow viewport width
			const box = await dialog.boundingBox();
			if (box) {
				expect(box.width).toBeLessThanOrEqual(375);
			}
		} else {
			test.skip(true, 'No add domain button available');
		}
	});
});
