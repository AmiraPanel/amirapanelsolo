import { test, expect, selectFirstDomain } from './fixtures';

test.describe('Laravel', () => {
	test('loads Laravel page', async ({ authenticatedPage: page }) => {
		await page.goto('/laravel');
		await expect(page.getByRole('heading', { name: 'Laravel', level: 1 })).toBeVisible();
		await expect(
			page.getByText('One-click Laravel installer and management.')
		).toBeVisible();
	});

	test('gates the page behind a domain picker', async ({ authenticatedPage: page }) => {
		await page.goto('/laravel');
		await expect(page.getByRole('button', { name: /select a domain/i })).toBeVisible();
		await expect(
			page.getByText('Choose a domain to manage Laravel installations.')
		).toBeVisible();
	});

	test('shows installs list or empty state after selecting a domain', async ({
		authenticatedPage: page
	}) => {
		await page.goto('/laravel');
		const selected = await selectFirstDomain(page);
		test.skip(!selected, 'No domains on this instance to manage Laravel for');

		// Either the "No Laravel installations" empty state, or the installs table.
		const empty = page.getByText('No Laravel installations');
		const table = page.getByText('Laravel Installations');
		await expect(empty.or(table).first()).toBeVisible();
	});

	test('has an Install Laravel button after selecting a domain', async ({
		authenticatedPage: page
	}) => {
		await page.goto('/laravel');
		const selected = await selectFirstDomain(page);
		test.skip(!selected, 'No domains on this instance to manage Laravel for');

		const installBtn = page.getByRole('button', { name: 'Install Laravel' }).first();
		await expect(installBtn).toBeVisible();

		await installBtn.click();
		const dialog = page.getByRole('dialog');
		await expect(dialog).toBeVisible();
		await expect(dialog.getByText('Install Laravel').first()).toBeVisible();
	});
});
