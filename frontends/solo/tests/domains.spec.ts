import { test, expect } from './fixtures';

test.describe('Domains', () => {
	test('loads domains page', async ({ authenticatedPage: page }) => {
		await page.goto('/domains');
		await expect(page.getByRole('heading', { name: 'Domains', exact: true })).toBeVisible();
	});

	test('shows domain table or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/domains');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/no domain/i).isVisible().catch(() => false);
		expect(hasTable || hasEmpty).toBeTruthy();
	});

	test('has add domain button', async ({ authenticatedPage: page }) => {
		await page.goto('/domains');
		await expect(page.getByRole('button', { name: /add domain/i }).first()).toBeVisible();
	});

	test('opens add domain dialog', async ({ authenticatedPage: page }) => {
		await page.goto('/domains');
		await page.getByRole('button', { name: /add domain/i }).first().click();
		await expect(page.getByText('Domain Name')).toBeVisible();
	});

	test('add domain dialog has required fields', async ({ authenticatedPage: page }) => {
		await page.goto('/domains');
		await page.getByRole('button', { name: /add domain/i }).first().click();
		await page.waitForTimeout(500);
		await expect(page.getByLabel('Domain Name')).toBeVisible();
		// Should have a submit button
		await expect(page.getByRole('button', { name: /create domain/i })).toBeVisible();
	});

	test('navigates to domain detail page', async ({ authenticatedPage: page }) => {
		await page.goto('/domains');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);

		// Click first domain link if table exists
		const firstDomainLink = page.locator('table a').first();
		const hasLink = await firstDomainLink.isVisible().catch(() => false);
		if (hasLink) {
			await firstDomainLink.click();
			await page.waitForLoadState('domcontentloaded');
			await page.waitForTimeout(2000);
			// Domain detail page should show domain info
			const hasDomainDetail = await page.getByText(/DNS|Files|SSL|Settings/i).first().isVisible().catch(() => false);
			expect(hasDomainDetail).toBeTruthy();
		} else {
			test.skip(true, 'No domains available to navigate to detail page');
		}
	});

	test('domain detail shows DNS records tab', async ({ authenticatedPage: page }) => {
		await page.goto('/domains');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);

		const firstDomainLink = page.locator('table a').first();
		const hasLink = await firstDomainLink.isVisible().catch(() => false);
		if (hasLink) {
			await firstDomainLink.click();
			await page.waitForLoadState('domcontentloaded');
			await page.waitForTimeout(2000);
			const hasDns = await page.getByText(/DNS/i).first().isVisible().catch(() => false);
			expect(hasDns).toBeTruthy();
		} else {
			test.skip(true, 'No domains available');
		}
	});
});
