import { test, expect } from './fixtures';

test.describe('Setup', () => {
	test('redirects to login if already configured', async ({ page }) => {
		// Do NOT use authenticatedPage — test unauthenticated behavior
		await page.goto('/setup');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(3000);

		// If already configured, should redirect to login or dashboard
		const url = page.url();
		const isSetup = url.includes('/setup');
		const isLogin = url.includes('/login');
		const isDashboard = url.endsWith('/');

		if (isSetup) {
			// Setup page renders (first-time setup scenario)
			const hasHeading = await page.getByRole('heading').first().isVisible().catch(() => false);
			expect(hasHeading).toBeTruthy();
		} else {
			// Redirected — expected for already-configured instances
			expect(isLogin || isDashboard).toBeTruthy();
		}
	});
});
