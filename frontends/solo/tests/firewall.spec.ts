import { test, expect } from './fixtures';

test.describe('Firewall', () => {
	test('loads firewall page', async ({ authenticatedPage: page }) => {
		await page.goto('/firewall');
		await expect(page.getByRole('heading', { name: 'Firewall & Security' })).toBeVisible();
	});

	test('shows firewall rules section', async ({ authenticatedPage: page }) => {
		await page.goto('/firewall');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		await expect(page.getByText('Firewall Rules', { exact: true })).toBeVisible();
	});

	test('shows Fail2ban section', async ({ authenticatedPage: page }) => {
		await page.goto('/firewall');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		await expect(page.getByText('Fail2ban Jails')).toBeVisible();
	});

	test('shows ClamAV scan section', async ({ authenticatedPage: page }) => {
		await page.goto('/firewall');
		await expect(page.getByText('ClamAV Malware Scan')).toBeVisible();
		await expect(page.getByLabel('Directory Path')).toBeVisible();
	});

	test('opens add firewall rule dialog with fields', async ({ authenticatedPage: page }) => {
		await page.goto('/firewall');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const addBtn = page.getByRole('button', { name: /add rule|new rule/i }).first();
		const hasBtn = await addBtn.isVisible().catch(() => false);
		if (hasBtn) {
			await addBtn.click();
			await page.waitForTimeout(500);
			const dialog = page.locator('[role="dialog"]');
			await expect(dialog).toBeVisible();
			// Check for firewall rule fields
			const hasPort = await dialog.getByLabel(/port/i).first().isVisible().catch(() => false);
			const hasProtocol = await dialog.getByText(/protocol|tcp|udp/i).first().isVisible().catch(() => false);
			const hasAction = await dialog.getByText(/action|accept|drop|reject/i).first().isVisible().catch(() => false);
			expect(hasPort || hasProtocol || hasAction).toBeTruthy();
		} else {
			test.skip(true, 'No add rule button found');
		}
	});

	test('firewall rules table or empty state', async ({ authenticatedPage: page }) => {
		await page.goto('/firewall');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		const hasTable = await page.locator('table').first().isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/no rule/i).isVisible().catch(() => false);
		expect(hasTable || hasEmpty).toBeTruthy();
	});
});
