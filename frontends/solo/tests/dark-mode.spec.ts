import { test, expect } from './fixtures';

test.describe('Dark Mode', () => {
	test('theme toggle is visible in header', async ({ authenticatedPage: page }) => {
		// The ThemeToggle renders a button with sr-only "Toggle theme" text
		await expect(page.getByRole('button', { name: 'Toggle theme' })).toBeVisible();
	});

	test('can switch to light mode', async ({ authenticatedPage: page }) => {
		await page.getByRole('button', { name: 'Toggle theme' }).click();
		await page.getByRole('menuitem', { name: 'Light' }).click();
		await page.waitForTimeout(500);
		const htmlClass = await page.locator('html').getAttribute('class') ?? '';
		expect(htmlClass).not.toContain('dark');
	});

	test('can switch to dark mode', async ({ authenticatedPage: page }) => {
		await page.getByRole('button', { name: 'Toggle theme' }).click();
		await page.getByRole('menuitem', { name: 'Dark' }).click();
		await page.waitForTimeout(500);
		const htmlClass = await page.locator('html').getAttribute('class') ?? '';
		expect(htmlClass).toContain('dark');
	});

	test('theme persists across page reload', async ({ authenticatedPage: page }) => {
		// Switch to dark explicitly
		await page.getByRole('button', { name: 'Toggle theme' }).click();
		await page.getByRole('menuitem', { name: 'Dark' }).click();
		await page.waitForTimeout(500);

		// Reload
		await page.reload();
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(1000);

		const htmlClass = await page.locator('html').getAttribute('class') ?? '';
		expect(htmlClass).toContain('dark');
	});

	test('login page has theme toggle', async ({ page }) => {
		await page.goto('/login');
		await page.waitForLoadState('domcontentloaded');
		await expect(page.getByRole('button', { name: 'Toggle theme' })).toBeVisible();
	});
});
