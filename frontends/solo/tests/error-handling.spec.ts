import { test, expect } from './fixtures';

test.describe('Error Handling', () => {
	test('shows error page for non-existent route', async ({ authenticatedPage: page }) => {
		await page.goto('/nonexistent-page-that-does-not-exist');
		await page.waitForLoadState('networkidle');
		// Should show 404 or error page
		const hasErrorStatus = await page.getByText('404').isVisible().catch(() => false);
		const hasErrorMessage = await page.getByText(/not found|error|unexpected/i).isVisible().catch(() => false);
		expect(hasErrorStatus || hasErrorMessage).toBeTruthy();
	});

	test('error page has dashboard link', async ({ authenticatedPage: page }) => {
		await page.goto('/nonexistent-page-that-does-not-exist');
		await page.waitForLoadState('networkidle');
		const dashboardLink = page.getByRole('link', { name: /dashboard/i }).or(
			page.getByRole('button', { name: /dashboard/i })
		);
		// At least one link/button to go back should exist
		const hasLink = await dashboardLink.first().isVisible().catch(() => false);
		const hasReload = await page.getByRole('button', { name: /reload/i }).isVisible().catch(() => false);
		expect(hasLink || hasReload).toBeTruthy();
	});
});
