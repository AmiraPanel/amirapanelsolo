import { test, expect, ADMIN_EMAIL, ADMIN_PASSWORD, isMobile } from './fixtures';

test.describe('Authentication', () => {
	test('shows login page', async ({ page }) => {
		await page.goto('/login');
		await expect(page.getByText('Sign in to your account')).toBeVisible();
		await expect(page.getByLabel('Email')).toBeVisible();
		await expect(page.getByLabel('Password')).toBeVisible();
	});

	test('rejects invalid credentials', async ({ page }) => {
		await page.goto('/login');
		await page.getByLabel('Email').fill('wrong@example.com');
		await page.getByLabel('Password').fill('wrongpassword');
		await page.getByRole('button', { name: 'Sign In' }).click();
		await expect(page.getByText('Error')).toBeVisible();
	});

	test('logs in with valid credentials', async ({ page }) => {
		await page.goto('/login');
		await page.getByLabel('Email').fill(ADMIN_EMAIL);
		await page.getByLabel('Password').fill(ADMIN_PASSWORD);
		await page.getByRole('button', { name: 'Sign In' }).click();
		await page.waitForURL('/');
		// On mobile, sidebar is collapsed — check for main content instead
		if (isMobile(page)) {
			await expect(page.getByRole('button', { name: 'Toggle Sidebar' }).first()).toBeVisible();
		} else {
			await expect(page.getByRole('link', { name: 'Dashboard' })).toBeVisible();
		}
	});

	test('redirects unauthenticated users to login', async ({ page }) => {
		await page.goto('/');
		await page.waitForURL('/login');
		await expect(page.getByText('Sign in to your account')).toBeVisible();
	});

	test('logs out successfully', async ({ authenticatedPage: page }) => {
		// On mobile, open sidebar sheet first
		if (isMobile(page)) {
			await page.getByRole('button', { name: 'Toggle Sidebar' }).first().click();
			await page.waitForTimeout(300);
		}
		// Open user menu in sidebar footer
		await page.locator('[data-sidebar="footer"]').getByRole('button').click();
		await page.getByText('Log out').click();
		await page.waitForURL('/login');
		await expect(page.getByText('Sign in to your account')).toBeVisible();
	});
});
