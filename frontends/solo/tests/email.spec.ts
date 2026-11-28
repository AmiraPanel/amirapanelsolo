import { test, expect } from './fixtures';

test.describe('Email', () => {
	test('loads email page', async ({ authenticatedPage: page }) => {
		await page.goto('/email');
		await expect(page.getByRole('heading', { name: 'Email Accounts', exact: true })).toBeVisible();
	});

	test('shows sub-tabs (Accounts, Forwarders, Deliverability)', async ({ authenticatedPage: page }) => {
		await page.goto('/email');
		await page.waitForLoadState('domcontentloaded');
		await expect(page.getByRole('tab', { name: /Accounts/i })).toBeVisible();
		await expect(page.getByRole('tab', { name: /Forwarders/i })).toBeVisible();
		await expect(page.getByRole('tab', { name: /Deliverability/i })).toBeVisible();
	});

	test('shows email accounts table or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/email');
		await page.waitForLoadState('domcontentloaded');
		await expect(
			page.getByText(/All Email Accounts|No email accounts/i).first()
		).toBeVisible({ timeout: 10000 });
	});

	test('shows Create Account button', async ({ authenticatedPage: page }) => {
		await page.goto('/email');
		await page.waitForLoadState('domcontentloaded');
		await expect(
			page.getByRole('button', { name: /Create Account/i })
		).toBeVisible({ timeout: 10000 });
	});

	test('opens create email account dialog with fields', async ({ authenticatedPage: page }) => {
		await page.goto('/email');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		await page.getByRole('button', { name: /Create Account/i }).click();
		await page.waitForTimeout(500);
		const dialog = page.locator('[role="dialog"]');
		await expect(dialog).toBeVisible();
		// Check for email-specific fields
		const hasEmailField = await dialog.getByLabel(/email|address|username/i).first().isVisible().catch(() => false);
		const hasPasswordField = await dialog.getByLabel(/password/i).first().isVisible().catch(() => false);
		expect(hasEmailField).toBeTruthy();
		expect(hasPasswordField).toBeTruthy();
	});

	test('can switch between sub-tabs', async ({ authenticatedPage: page }) => {
		await page.goto('/email');
		await page.waitForLoadState('domcontentloaded');
		await expect(
			page.getByText(/All Email Accounts|No email accounts/i).first()
		).toBeVisible({ timeout: 10000 });

		// Switch to Forwarders tab
		await page.getByRole('tab', { name: /Forwarders/i }).click();
		await expect(
			page.getByText(/Email Forwarders|No forwarders/i).first()
		).toBeVisible({ timeout: 10000 });

		// Switch to Deliverability tab
		await page.getByRole('tab', { name: /Deliverability/i }).click();
		await expect(
			page.getByText(/Email Deliverability|No domains/i).first()
		).toBeVisible({ timeout: 10000 });
	});

	test('forwarders tab has create forwarder button', async ({ authenticatedPage: page }) => {
		await page.goto('/email');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		await page.getByRole('tab', { name: /Forwarders/i }).click();
		await page.waitForTimeout(1000);
		const hasCreateBtn = await page.getByRole('button', { name: /create forwarder|add forwarder/i }).first().isVisible().catch(() => false);
		expect(hasCreateBtn).toBeTruthy();
	});
});
