import { test, expect } from './fixtures';

test.describe('OAuth', () => {
	test('OAuth authorize page renders', async ({ page }) => {
		// Navigate to OAuth page without authentication
		await page.goto('/oauth/authorize');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);

		// Should show either the OAuth form or redirect to login
		const url = page.url();
		const isOAuth = url.includes('/oauth');
		const isLogin = url.includes('/login');

		if (isOAuth) {
			const hasHeading = await page.getByRole('heading').first().isVisible().catch(() => false);
			const hasForm = await page.locator('form').first().isVisible().catch(() => false);
			const hasContent = await page.getByText(/authorize|grant|allow|login/i).first().isVisible().catch(() => false);
			expect(hasHeading || hasForm || hasContent).toBeTruthy();
		} else {
			// Redirected to login — expected behavior
			expect(isLogin).toBeTruthy();
		}
	});

	test('OAuth authorize page renders when authenticated', async ({ authenticatedPage: page }) => {
		await page.goto('/oauth/authorize');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);

		const hasHeading = await page.getByRole('heading').first().isVisible().catch(() => false);
		const hasContent = await page.getByText(/authorize|grant|allow|OAuth|client/i).first().isVisible().catch(() => false);
		expect(hasHeading || hasContent).toBeTruthy();
	});
});
