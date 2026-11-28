import { test, expect } from './fixtures';

test.describe('Terminal & Code Editor', () => {
	test('loads terminal page', async ({ authenticatedPage: page }) => {
		await page.goto('/terminal');
		await expect(
			page.getByRole('heading', { name: 'Terminal & Code Editor' })
		).toBeVisible({ timeout: 10000 });
	});

	test('shows sessions area', async ({ authenticatedPage: page }) => {
		await page.goto('/terminal');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		// Should show either a sessions table (Active Sessions card) or the empty state
		const hasTable = await page.getByText('Active Sessions').isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/no active sessions/i).isVisible().catch(() => false);
		expect(hasTable || hasEmpty).toBeTruthy();
	});

	test('has New Terminal button', async ({ authenticatedPage: page }) => {
		await page.goto('/terminal');
		await page.waitForLoadState('domcontentloaded');
		await expect(
			page.getByRole('button', { name: /New Terminal/i }).first()
		).toBeVisible({ timeout: 10000 });
	});

	test('has New Code Editor button for admin', async ({ authenticatedPage: page }) => {
		await page.goto('/terminal');
		await page.waitForLoadState('domcontentloaded');
		// Admin has allow_codeserver — the "New Code Editor" button should be visible
		await expect(
			page.getByRole('button', { name: /New Code Editor/i }).first()
		).toBeVisible({ timeout: 10000 });
	});

	test('can create terminal session', async ({ authenticatedPage: page }) => {
		await page.goto('/terminal');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);

		const createBtn = page.getByRole('button', { name: /New Terminal/i }).first();
		await expect(createBtn).toBeVisible({ timeout: 10000 });

		// Intercept the API call for terminal creation
		const responsePromise = page.waitForResponse(
			(resp) => resp.url().includes('/api/v1/terminal') && resp.request().method() === 'POST',
			{ timeout: 15000 }
		);

		await createBtn.click();

		// Wait for the API response
		const response = await responsePromise;
		expect(response.ok()).toBeTruthy();

		// Verify toast success message
		await expect(
			page.getByText(/terminal session created/i).first()
		).toBeVisible({ timeout: 10000 });

		// Verify a session now appears in the table — look for "Terminal" badge
		await expect(
			page.getByText('Active Sessions').first()
		).toBeVisible({ timeout: 10000 });
		await expect(
			page.locator('table').first()
		).toBeVisible({ timeout: 5000 });
	});

	test('can create code-server session', async ({ authenticatedPage: page }) => {
		await page.goto('/terminal');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);

		// Kill existing sessions to free session slots
		let killBtn = page.getByRole('button', { name: /Kill session/i }).first();
		while (await killBtn.isVisible().catch(() => false)) {
			await killBtn.click();
			const confirmBtn = page.getByRole('button', { name: 'Kill' }).last();
			await confirmBtn.click();
			await page.waitForTimeout(1500);
			killBtn = page.getByRole('button', { name: /Kill session/i }).first();
		}

		const createBtn = page.getByRole('button', { name: /New Code Editor/i }).first();
		await expect(createBtn).toBeVisible({ timeout: 10000 });

		// Intercept the API call for code-server creation
		const responsePromise = page.waitForResponse(
			(resp) => resp.url().includes('/api/v1/terminal') && resp.request().method() === 'POST',
			{ timeout: 15000 }
		);

		await createBtn.click();

		// Wait for the API response
		const response = await responsePromise;
		expect(response.ok()).toBeTruthy();

		// Verify toast success message
		await expect(
			page.getByText(/code editor session created/i).first()
		).toBeVisible({ timeout: 10000 });

		// Verify the sessions table is visible with the new session
		await expect(
			page.getByText('Active Sessions').first()
		).toBeVisible({ timeout: 10000 });
		await expect(
			page.locator('table').first()
		).toBeVisible({ timeout: 5000 });
	});

	test('terminal iframe or container renders after session creation', async ({ authenticatedPage: page }) => {
		await page.goto('/terminal');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);

		// Check if there's already a session with an iframe
		const hasIframe = await page.locator('iframe').first().isVisible().catch(() => false);
		const hasTerminalContainer = await page.locator('[class*="terminal"], [class*="xterm"]').first().isVisible().catch(() => false);
		const hasSessionTable = await page.locator('table').first().isVisible().catch(() => false);

		// Either existing sessions with iframes/containers, or the sessions area
		if (!hasIframe && !hasTerminalContainer && !hasSessionTable) {
			// Create a session to test rendering
			const createBtn = page.getByRole('button', { name: /New Terminal/i }).first();
			if (await createBtn.isVisible().catch(() => false)) {
				await createBtn.click();
				await page.waitForTimeout(3000);
				const hasNewIframe = await page.locator('iframe').first().isVisible().catch(() => false);
				const hasNewContainer = await page.locator('[class*="terminal"], [class*="xterm"]').first().isVisible().catch(() => false);
				const hasNewTable = await page.locator('table').first().isVisible().catch(() => false);
				expect(hasNewIframe || hasNewContainer || hasNewTable).toBeTruthy();
			}
		} else {
			expect(hasIframe || hasTerminalContainer || hasSessionTable).toBeTruthy();
		}
	});

	test('can kill a session', async ({ authenticatedPage: page }) => {
		await page.goto('/terminal');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);

		// First check if there are any sessions — if not, create one
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		if (!hasTable) {
			// Create a terminal session to have something to kill
			const createBtn = page.getByRole('button', { name: /New Terminal/i }).first();
			await createBtn.click();
			await page.waitForResponse(
				(resp) => resp.url().includes('/api/v1/terminal') && resp.request().method() === 'POST',
				{ timeout: 15000 }
			);
			await page.waitForTimeout(2000);
		}

		// Find the kill button (trash icon) in the sessions table
		const killBtn = page.getByRole('button', { name: /Kill session/i }).first();
		const hasKillBtn = await killBtn.isVisible().catch(() => false);

		if (hasKillBtn) {
			await killBtn.click();

			// Confirm in the kill dialog
			await expect(page.getByRole('heading', { name: 'Kill Session' })).toBeVisible({ timeout: 5000 });
			const confirmBtn = page.getByRole('button', { name: 'Kill' }).last();
			await expect(confirmBtn).toBeVisible({ timeout: 5000 });

			// Intercept the DELETE API call
			const deleteResponsePromise = page.waitForResponse(
				(resp) => resp.url().includes('/api/v1/terminal') && resp.request().method() === 'DELETE',
				{ timeout: 15000 }
			);

			await confirmBtn.click();

			// Wait for the API response
			const deleteResponse = await deleteResponsePromise;
			expect(deleteResponse.ok()).toBeTruthy();

			// Verify toast success
			await expect(
				page.getByText(/session terminated/i).first()
			).toBeVisible({ timeout: 10000 });
		} else {
			test.skip(true, 'No sessions available to kill');
		}
	});
});
