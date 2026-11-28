import { test, expect, selectFirstDomain } from './fixtures';

test.describe('Hotlink Protection', () => {
	test('loads hotlink protection page', async ({ authenticatedPage: page }) => {
		await page.goto('/hotlink-protection');
		await expect(
			page.getByRole('heading', { name: 'Hotlink Protection', level: 1 })
		).toBeVisible();
		// With no domains at all the page points at "Add a domain" instead.
		const noDomains = page.getByRole('heading', { name: 'No domains yet' });
		await expect(noDomains.or(page.getByRole('button', { name: /select a domain/i })).first()).toBeVisible();
		if (await noDomains.isVisible()) {
			await expect(page.getByRole('link', { name: 'Add a domain' })).toHaveAttribute('href', /domains/);
			return;
		}
		// Until a domain is picked the page shows only the picker + empty state.
		await expect(page.getByRole('button', { name: /select a domain/i })).toBeVisible();
		await expect(
			page.getByText('Choose a domain above to configure hotlink protection.')
		).toBeVisible();
	});

	test('shows enable/disable toggle after selecting a domain', async ({
		authenticatedPage: page
	}) => {
		await page.goto('/hotlink-protection');
		const selected = await selectFirstDomain(page);
		test.skip(!selected, 'No domains on this instance to configure hotlink protection for');

		await expect(page.getByText('Protection Settings').first()).toBeVisible();
		await expect(page.getByText('Enable Hotlink Protection').first()).toBeVisible();
		// The toggle is a shadcn Switch (role=switch) bound to the enabled flag.
		await expect(page.locator('#hotlink-enabled')).toBeVisible();
		await expect(page.getByRole('switch').first()).toBeVisible();
	});

	test('shows allowed domains configuration after selecting a domain', async ({
		authenticatedPage: page
	}) => {
		await page.goto('/hotlink-protection');
		const selected = await selectFirstDomain(page);
		test.skip(!selected, 'No domains on this instance to configure hotlink protection for');

		// "Allowed Domains" is the allow-list textarea; "Redirect URL" is where
		// blocked requests go. Both are part of the real Solo settings card.
		await expect(page.getByText('Allowed Domains').first()).toBeVisible();
		await expect(page.locator('textarea#allowed-domains')).toBeVisible();
		await expect(page.getByText('Redirect URL').first()).toBeVisible();
		await expect(page.locator('input#redirect-url')).toBeVisible();
		await expect(page.getByRole('button', { name: /save settings/i })).toBeVisible();
	});

	test('shows protected file extensions after selecting a domain', async ({
		authenticatedPage: page
	}) => {
		await page.goto('/hotlink-protection');
		const selected = await selectFirstDomain(page);
		test.skip(!selected, 'No domains on this instance to configure hotlink protection for');

		await expect(page.getByText('Protected File Extensions').first()).toBeVisible();
		await expect(page.getByRole('checkbox').first()).toBeVisible();
		await expect(page.locator('input#extensions-raw')).toBeVisible();
	});
});
