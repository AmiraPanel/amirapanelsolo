import { test, expect, selectFirstDomain } from './fixtures';

test.describe('Redirects', () => {
	test('loads redirects page', async ({ authenticatedPage: page }) => {
		await page.goto('/redirects');
		await expect(page.getByRole('heading', { name: 'URL Redirects', level: 1 })).toBeVisible();
		await expect(page.getByText('Manage URL redirects for your domains.')).toBeVisible();
	});

	test('Add Redirect is disabled until a domain is selected', async ({
		authenticatedPage: page
	}) => {
		await page.goto('/redirects');

		// Header action is present but disabled while no domain is chosen.
		const addBtn = page.getByRole('button', { name: 'Add Redirect' }).first();
		await expect(addBtn).toBeVisible();
		await expect(addBtn).toBeDisabled();
		const noDomains = page.getByRole('heading', { name: 'No domains yet' });
		await expect(
			noDomains.or(page.getByText('Choose a domain above to manage its URL redirects.')).first()
		).toBeVisible();
		test.skip(await noDomains.isVisible(), 'No domains on this instance to manage redirects for');

		const selected = await selectFirstDomain(page);
		test.skip(!selected, 'No domains on this instance to manage redirects for');

		await expect(page.getByRole('button', { name: 'Add Redirect' }).first()).toBeEnabled();
	});

	test('shows redirect list or empty state after selecting a domain', async ({
		authenticatedPage: page
	}) => {
		await page.goto('/redirects');
		const selected = await selectFirstDomain(page);
		test.skip(!selected, 'No domains on this instance to manage redirects for');

		// Summary stat cards render for the selected domain either way.
		await expect(page.getByText('Total Redirects')).toBeVisible();
		await expect(page.getByText('301 Permanent').first()).toBeVisible();

		const empty = page.getByText('No redirects', { exact: true });
		const table = page.getByText('All Redirects');
		await expect(empty.or(table).first()).toBeVisible();
	});

	test('opens add redirect dialog after selecting a domain', async ({
		authenticatedPage: page
	}) => {
		await page.goto('/redirects');
		const selected = await selectFirstDomain(page);
		test.skip(!selected, 'No domains on this instance to manage redirects for');

		await page.getByRole('button', { name: 'Add Redirect' }).first().click();

		const dialog = page.getByRole('dialog');
		await expect(dialog).toBeVisible();
		await expect(dialog.getByText('Add Redirect').first()).toBeVisible();
		await expect(dialog.locator('input#source-path')).toBeVisible();
		await expect(dialog.locator('input#dest-url')).toBeVisible();
		await expect(dialog.getByText('Redirect Type')).toBeVisible();
	});
});
