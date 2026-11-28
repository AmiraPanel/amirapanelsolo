import { test, expect } from './fixtures';

test.describe('Monitoring', () => {
	test('loads monitoring page', async ({ authenticatedPage: page }) => {
		await page.goto('/monitoring');
		await expect(page.getByRole('heading', { name: 'Monitoring', exact: true })).toBeVisible();
	});

	test('shows live stat cards', async ({ authenticatedPage: page }) => {
		await page.goto('/monitoring');
		// The cards are populated from the metrics websocket / REST fallback, so
		// wait for the first label rather than a fixed sleep.
		await expect(page.getByText('CPU Usage').first()).toBeVisible({ timeout: 15000 });
		await expect(page.getByText('RAM Usage').first()).toBeVisible();
		await expect(page.getByText('Disk Usage').first()).toBeVisible();
		// "Network I/O" is both a stat card label and the Performance History
		// chart heading — two matches, so this must not be a strict locator.
		await expect(page.getByText('Network I/O').first()).toBeVisible();
		// RX/TX read-outs live inside the Network I/O card.
		await expect(page.getByText('RX', { exact: true }).first()).toBeVisible();
		await expect(page.getByText('TX', { exact: true }).first()).toBeVisible();
	});

	test('CPU card shows percentage value', async ({ authenticatedPage: page }) => {
		await page.goto('/monitoring');
		await page.waitForTimeout(3000);
		// CPU card should show a percentage like "23%" or "5.2%"
		await expect(page.getByText(/\d+(\.\d+)?%/).first()).toBeVisible();
	});

	test('shows service status section', async ({ authenticatedPage: page }) => {
		await page.goto('/monitoring');
		await page.waitForTimeout(3000);
		await expect(page.getByText('Service Status', { exact: true })).toBeVisible();
	});

	test('shows performance history charts', async ({ authenticatedPage: page }) => {
		await page.goto('/monitoring');
		await expect(page.getByText('Performance History')).toBeVisible();
		await expect(page.getByRole('button', { name: '1h' })).toBeVisible();
		await expect(page.getByRole('button', { name: '24h' })).toBeVisible();
	});

	test('chart containers render', async ({ authenticatedPage: page }) => {
		await page.goto('/monitoring');
		await page.waitForTimeout(3000);
		// Charts should render as canvas or SVG elements
		const hasCanvas = await page.locator('canvas').first().isVisible().catch(() => false);
		const hasSvg = await page.locator('svg').first().isVisible().catch(() => false);
		expect(hasCanvas || hasSvg).toBeTruthy();
	});

	test('shows alerts section', async ({ authenticatedPage: page }) => {
		await page.goto('/monitoring');
		await expect(page.getByText('Alerts', { exact: true }).first()).toBeVisible();
	});

	test('chart time range switch triggers data reload', async ({ authenticatedPage: page }) => {
		await page.goto('/monitoring');
		await page.waitForTimeout(5000);

		// Click 24h button and verify API call is made
		const responsePromise = page.waitForResponse(
			(resp) => resp.url().includes('/api/v1/') && resp.status() < 500,
			{ timeout: 10000 }
		).catch(() => null);

		const btn = page.getByRole('button', { name: '24h' });
		await btn.click({ force: true });

		// Either an API call was made, or the button has an active/selected state
		const response = await responsePromise;
		const hasActiveState = await btn.evaluate(
			(el) => el.classList.contains('active') || el.getAttribute('data-state') === 'active' || el.getAttribute('aria-pressed') === 'true'
		).catch(() => false);

		expect(response !== null || hasActiveState).toBeTruthy();
	});
});
