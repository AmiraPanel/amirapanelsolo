import { test, expect, selectFirstDomain } from './fixtures';

/**
 * NOTE ON SCOPE: Solo's /php-tools page is *not* a phpinfo/extension browser.
 * It is "Composer, Artisan and document root management for any PHP project"
 * (its own subtitle). Per-domain PHP *version* selection lives on the domain
 * detail page (/domains/[id], Settings tab) and the server-wide PHP Version
 * Manager lives in /admin/settings — neither is on this page, so the old
 * "current PHP version" / "phpinfo" / "extensions" assertions were testing a
 * UI that does not exist in Solo.
 */
test.describe('PHP Tools', () => {
	test('loads PHP tools page', async ({ authenticatedPage: page }) => {
		await page.goto('/php-tools');
		await expect(page.getByRole('heading', { name: 'PHP Tools', level: 1 })).toBeVisible();
		await expect(
			page.getByText('Composer, Artisan and document root management for any PHP project.')
		).toBeVisible();
	});

	test('gates the page behind a domain picker', async ({ authenticatedPage: page }) => {
		await page.goto('/php-tools');
		await expect(page.getByRole('button', { name: /select a domain/i })).toBeVisible();
		await expect(page.getByText('Choose a domain to manage PHP tools.')).toBeVisible();
	});

	test('shows document root management after selecting a domain', async ({
		authenticatedPage: page
	}) => {
		await page.goto('/php-tools');
		const selected = await selectFirstDomain(page);
		test.skip(!selected, 'No domains on this instance to manage PHP tools for');

		await expect(page.getByText('Document Root').first()).toBeVisible();
		await expect(page.getByText('Current:').first()).toBeVisible();
		// Either a suggested-subdirectory picker or the free-text subdirectory
		// input is rendered, and both come with an Apply button.
		await expect(page.getByRole('button', { name: 'Apply' }).first()).toBeVisible();
	});

	test('shows composer/artisan project state after selecting a domain', async ({
		authenticatedPage: page
	}) => {
		await page.goto('/php-tools');
		const selected = await selectFirstDomain(page);
		test.skip(!selected, 'No domains on this instance to manage PHP tools for');

		// The page reports what it detected in the document root. A domain with a
		// composer.json gets the Composer card (and, with artisan, the Artisan
		// card); a plain site gets neither, but still gets the docroot card and
		// the "no framework subdirectories" note.
		const composerCard = page.getByText('Composer', { exact: true });
		const artisanCard = page.getByText('Artisan Commands');
		const plainSiteNote = page.getByText(
			'No common framework subdirectories detected (public/, web/, html/).'
		);
		const docrootPicker = page.getByRole('button', { name: /select subdirectory/i });

		await expect(
			composerCard.or(artisanCard).or(plainSiteNote).or(docrootPicker).first()
		).toBeVisible();
	});
});
