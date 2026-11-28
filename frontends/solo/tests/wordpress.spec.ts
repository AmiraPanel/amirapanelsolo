import { test, expect, selectFirstDomain } from './fixtures';

test.describe('WordPress', () => {
	test('loads WordPress page', async ({ authenticatedPage: page }) => {
		await page.goto('/wordpress');
		await expect(page.getByRole('heading', { name: 'WordPress', level: 1 })).toBeVisible();
		await expect(
			page.getByText('One-click WordPress installer and management.')
		).toBeVisible();
	});

	test('gates the page behind a domain picker', async ({ authenticatedPage: page }) => {
		await page.goto('/wordpress');
		await expect(page.getByRole('button', { name: /select a domain/i })).toBeVisible();
		await expect(
			page.getByText('Choose a domain to manage WordPress installations.')
		).toBeVisible();
	});

	test('shows installs list or empty state after selecting a domain', async ({
		authenticatedPage: page
	}) => {
		await page.goto('/wordpress');
		const selected = await selectFirstDomain(page);
		test.skip(!selected, 'No domains on this instance to manage WordPress for');

		const empty = page.getByText('No WordPress installations');
		const table = page.getByText('WordPress Installations');
		await expect(empty.or(table).first()).toBeVisible();
	});

	test('opens the install dialog after selecting a domain', async ({
		authenticatedPage: page
	}) => {
		await page.goto('/wordpress');
		const selected = await selectFirstDomain(page);
		test.skip(!selected, 'No domains on this instance to manage WordPress for');

		const installBtn = page.getByRole('button', { name: 'Install WordPress' }).first();
		await expect(installBtn).toBeVisible();

		await installBtn.click();
		const dialog = page.getByRole('dialog');
		await expect(dialog).toBeVisible();
		await expect(dialog.getByText('Install WordPress').first()).toBeVisible();
		await expect(dialog.locator('input#wp-title')).toBeVisible();
		await expect(dialog.locator('input#wp-admin-user')).toBeVisible();
		await expect(dialog.locator('input#wp-admin-email')).toBeVisible();
	});
});
