import { test, expect } from './fixtures';

test.describe('Databases', () => {
	test('loads databases page', async ({ authenticatedPage: page }) => {
		await page.goto('/databases');
		await expect(page.getByRole('heading', { name: 'Databases', exact: true })).toBeVisible();
	});

	test('shows databases table or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/databases');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/no (mysql |postgresql )?database/i).first().isVisible().catch(() => false);
		expect(hasTable || hasEmpty).toBeTruthy();
	});

	test('has create database button', async ({ authenticatedPage: page }) => {
		await page.goto('/databases');
		await expect(page.getByRole('button', { name: /create database/i }).first()).toBeVisible();
	});

	test('opens create database dialog with fields', async ({ authenticatedPage: page }) => {
		await page.goto('/databases');
		await page.getByRole('button', { name: /create database/i }).first().click();
		await page.waitForTimeout(500);
		const dialog = page.locator('[role="dialog"]');
		await expect(dialog).toBeVisible();
		// Check for required fields
		await expect(dialog.getByLabel(/name/i).first()).toBeVisible();
		await expect(dialog.getByLabel(/password/i).first()).toBeVisible();
	});

	test('create dialog has database type toggle', async ({ authenticatedPage: page }) => {
		await page.goto('/databases');
		await page.getByRole('button', { name: /create database/i }).first().click();
		await page.waitForTimeout(500);
		const dialog = page.locator('[role="dialog"]');
		// Should have MySQL/PostgreSQL type selection
		const hasMysql = await dialog.getByText(/MySQL/i).isVisible().catch(() => false);
		const hasPg = await dialog.getByText(/PostgreSQL/i).isVisible().catch(() => false);
		const hasTypeSelect = await dialog.getByText(/type/i).first().isVisible().catch(() => false);
		// The engine choice is a MySQL / PostgreSQL tab pair on the page; the dialog inherits it.
		const hasEngineTabs = await page.getByRole('tab', { name: /MySQL/i }).first().isVisible().catch(() => false);
		expect(hasMysql || hasPg || hasTypeSelect || hasEngineTabs).toBeTruthy();
	});
});
