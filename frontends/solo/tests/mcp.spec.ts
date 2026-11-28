import { test, expect } from './fixtures';

test.describe('MCP', () => {
	test('loads MCP page', async ({ authenticatedPage: page }) => {
		await page.goto('/mcp');
		// Solo's page is "MCP / AI Deploy", not a bare "MCP".
		await expect(page.getByRole('heading', { name: 'MCP / AI Deploy', level: 1 })).toBeVisible();
	});

	test('shows connection endpoint', async ({ authenticatedPage: page }) => {
		await page.goto('/mcp');
		await page.waitForTimeout(2000);

		await expect(page.getByText('Connection Config', { exact: true })).toBeVisible();
		await expect(page.getByRole('button', { name: 'Claude JSON' })).toBeVisible();
		await expect(page.getByRole('button', { name: 'OpenClaw YAML' })).toBeVisible();
		// The generated config embeds the Streamable HTTP endpoint URL.
		await expect(page.getByText(/\/api\/v1\/mcp/).first()).toBeVisible();
		await expect(page.getByRole('heading', { name: 'Setup Instructions' })).toBeVisible();
	});

	test('shows available tools section', async ({ authenticatedPage: page }) => {
		await page.goto('/mcp');
		await page.waitForTimeout(2000);

		// Collapsible card titled "Available MCP Tools (<n>)".
		const toolsTitle = page.getByText(/Available MCP Tools \(\d+\)/).first();
		await expect(toolsTitle).toBeVisible();
		await expect(
			page.getByText('Tools available to connected AI assistants.')
		).toBeVisible();

		// Expanding it reveals the tool table.
		await toolsTitle.click();
		await page.waitForTimeout(500);
		await expect(page.getByRole('columnheader', { name: 'Tool' })).toBeVisible();
		await expect(page.getByRole('columnheader', { name: 'Category' })).toBeVisible();
	});

	test('shows API key management', async ({ authenticatedPage: page }) => {
		await page.goto('/mcp');
		await page.waitForTimeout(2000);

		// "API Keys" alone also matches the sidebar nav link, so assert on the
		// card's own description instead.
		await expect(
			page.getByText('Create and manage API keys for MCP authentication.')
		).toBeVisible();
		await expect(page.getByRole('button', { name: 'Create API Key' }).first()).toBeVisible();
		// Either the key table or the "no keys yet" state inside that card.
		await expect(
			page
				.getByRole('columnheader', { name: 'Key Prefix' })
				.or(page.getByText(/no api keys/i))
				.first()
		).toBeVisible();
	});
});
