import { test, expect } from '../fixtures';

test.describe('Admin MCP', () => {
	test('loads admin MCP page', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/mcp');
		await page.waitForLoadState('domcontentloaded');
		const hasHeading = await page.getByRole('heading', { name: /MCP/i }).first().isVisible().catch(() => false);
		expect(hasHeading).toBeTruthy();
	});

	test('shows MCP server configuration', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/mcp');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		// Admin MCP page should show server config — endpoint URL, enable/disable
		const hasEndpoint = await page.getByText(/endpoint|Streamable HTTP/i).first().isVisible().catch(() => false);
		const hasToggle = await page.locator('[role="switch"]').first().isVisible().catch(() => false);
		const hasConfig = await page.getByText(/MCP Server|Configuration/i).first().isVisible().catch(() => false);
		expect(hasEndpoint || hasToggle || hasConfig).toBeTruthy();
	});

	test('shows registered tools list', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/mcp');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		// Should list MCP tools with names
		const hasToolsSection = await page.getByText(/Available Tools|Registered Tools|Tool List/i).first().isVisible().catch(() => false);
		const hasToolCount = await page.getByText(/\d+\s*tools/i).first().isVisible().catch(() => false);
		expect(hasToolsSection || hasToolCount).toBeTruthy();
	});

	test('shows usage statistics', async ({ authenticatedPage: page }) => {
		await page.goto('/admin/mcp');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		// Should show usage stats — request count, active sessions, etc.
		const hasStats = await page.getByText(/Statistics|Usage|Requests|Sessions/i).first().isVisible().catch(() => false);
		const hasCards = await page.locator('[class*="card"]').count();
		expect(hasStats || hasCards > 1).toBeTruthy();
	});
});
