import { test, expect, isMobile } from './fixtures';

test.describe('Dashboard', () => {
	test('displays server status cards', async ({ authenticatedPage: page }) => {
		const main = page.locator('main');
		await expect(main.getByText('CPU Usage').first()).toBeVisible({ timeout: 10000 });
		await expect(main.getByText('RAM Usage').first()).toBeVisible();
		// Scoped to <main>: the sidebar also has a (possibly hidden) "Disk Usage" link.
		await expect(main.getByText('Disk Usage').first()).toBeVisible();
	});

	test('displays service status', async ({ authenticatedPage: page }) => {
		await expect(page.getByText('Service Status').first()).toBeVisible({ timeout: 10000 });
	});

	test('displays account summary', async ({ authenticatedPage: page }) => {
		// Solo's dashboard greets the single account and shows the license state.
		await expect(page.getByRole('heading', { name: /welcome back/i })).toBeVisible({ timeout: 10000 });
		// Licensed: the license card. Unlicensed: the free-plan banner.
		await expect(page.locator('main').getByText(/license|free plan/i).first()).toBeVisible();
	});

	test('displays recent activity', async ({ authenticatedPage: page }) => {
		await expect(page.getByText('Recent Activity', { exact: true })).toBeVisible({ timeout: 10000 });
	});

	test('sidebar navigation is visible', async ({ authenticatedPage: page }) => {
		// On mobile, open sidebar sheet first
		if (isMobile(page)) {
			await page.getByRole('button', { name: 'Toggle Sidebar' }).first().click();
			await page.waitForTimeout(300);
		}
		const sidebar = page.locator('[data-sidebar="sidebar"]');
		await expect(sidebar.getByText('Hosting', { exact: true })).toBeVisible();
		// Nav groups are collapsible; the dashboard is not inside "Hosting", so expand it.
		const domainsLink = sidebar.getByRole('link', { name: 'Domains' });
		if (!(await domainsLink.isVisible().catch(() => false))) {
			await sidebar.getByRole('button', { name: 'Hosting' }).first().click();
			await page.waitForTimeout(500);
		}
		await expect(domainsLink).toBeVisible();
		await expect(sidebar.getByRole('link', { name: 'Databases' })).toBeVisible();
	});
});
