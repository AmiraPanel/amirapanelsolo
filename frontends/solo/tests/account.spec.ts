import { test, expect } from './fixtures';

test.describe('Account', () => {
	test('loads account page', async ({ authenticatedPage: page }) => {
		await page.goto('/account');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /Account|Profile/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows profile form', async ({ authenticatedPage: page }) => {
		await page.goto('/account');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasEmail = await page.getByLabel(/email/i).first().isVisible().catch(() => false);
		const hasName = await page.getByLabel(/name/i).first().isVisible().catch(() => false);
		expect(hasEmail || hasName).toBeTruthy();
	});

	test('shows change password section', async ({ authenticatedPage: page }) => {
		await page.goto('/account');
		await page.waitForLoadState('domcontentloaded');
		// Password and 2FA live under the Security tab.
		await page.getByRole('tab', { name: 'Security' }).click();
		await page.waitForTimeout(1000);
		const hasPassword = await page.getByText(/change password|password/i).first().isVisible().catch(() => false);
		expect(hasPassword).toBeTruthy();
	});

	test('shows 2FA section', async ({ authenticatedPage: page }) => {
		await page.goto('/account');
		await page.waitForLoadState('domcontentloaded');
		// Password and 2FA live under the Security tab.
		await page.getByRole('tab', { name: 'Security' }).click();
		await page.waitForTimeout(1000);
		const has2fa = await page.getByText(/two-factor|2FA|authenticator|TOTP/i).first().isVisible().catch(() => false);
		expect(has2fa).toBeTruthy();
	});
});
