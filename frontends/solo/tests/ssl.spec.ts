import { test, expect } from './fixtures';

test.describe('SSL Certificates', () => {
	test('loads SSL page', async ({ authenticatedPage: page }) => {
		await page.goto('/ssl');
		await expect(
			page.getByRole('heading', { name: 'SSL/TLS Certificates', level: 1 })
		).toBeVisible();
		await expect(
			page.getByText('Overview of SSL certificate status across all your domains.')
		).toBeVisible();
	});

	test('shows the certificate status table or a no-domains empty state', async ({
		authenticatedPage: page
	}) => {
		await page.goto('/ssl');
		await page.waitForTimeout(2000);

		const noDomains = page.getByText('Add a domain first to manage SSL certificates.');
		if (await noDomains.isVisible().catch(() => false)) {
			await expect(page.getByRole('button', { name: 'Go to Domains' })).toBeVisible();
			return;
		}

		// Summary cards + the per-domain certificate table.
		await expect(page.getByText('Total Domains')).toBeVisible();
		await expect(page.getByText('SSL Secured')).toBeVisible();
		await expect(page.getByText('Expiring Soon')).toBeVisible();
		await expect(page.getByText('Certificate Status', { exact: true })).toBeVisible();
		await expect(page.getByRole('columnheader', { name: 'Auto-Renew' })).toBeVisible();
	});

	test('each domain row exposes a Manage action', async ({ authenticatedPage: page }) => {
		await page.goto('/ssl');
		await page.waitForTimeout(2000);

		const manage = page.getByRole('button', { name: 'Manage' }).first();
		const hasDomains = await manage.isVisible().catch(() => false);
		test.skip(!hasDomains, 'No domains on this instance to manage SSL for');

		// Status column shows the real per-domain state.
		await expect(
			page.getByText('Secured', { exact: true }).or(page.getByText('Not Secured')).first()
		).toBeVisible();
	});

	test('Manage opens the domain SSL tab with certificate actions', async ({
		authenticatedPage: page
	}) => {
		await page.goto('/ssl');
		await page.waitForTimeout(2000);

		const manage = page.getByRole('button', { name: 'Manage' }).first();
		const hasDomains = await manage.isVisible().catch(() => false);
		test.skip(!hasDomains, 'No domains on this instance to manage SSL for');

		await manage.click();
		// Manage routes to /domains/<id>?tab=ssl
		await page.waitForURL(/\/domains\/[^/?]+\?tab=ssl/, { timeout: 15000 });
		await page.locator('main').first().waitFor({ state: 'visible', timeout: 10000 });
		await page.waitForTimeout(2000);

		// Scoped to the card description: the bare string "SSL Certificate" also
		// matches the hidden "SSL Certificates" sidebar link.
		await expect(
			page.getByText('Manage SSL/TLS certificates for secure HTTPS connections.')
		).toBeVisible();
		// Uploading a custom cert is always offered; requesting/renewing/removing
		// depend on whether the domain is already secured.
		await expect(
			page.getByRole('button', { name: 'Upload Custom Certificate' })
		).toBeVisible();
		await expect(
			page
				.getByRole('button', { name: "Request Let's Encrypt Certificate" })
				.or(page.getByRole('button', { name: 'Renew Now' }))
				.or(page.getByRole('button', { name: 'Remove SSL' }))
				.first()
		).toBeVisible();
	});
});
