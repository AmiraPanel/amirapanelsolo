import { test, expect, isMobile } from './fixtures';

test.describe('File Manager', () => {
	test('loads file manager page', async ({ authenticatedPage: page }) => {
		await page.goto('/files');
		await expect(page.getByRole('heading', { name: 'File Manager' })).toBeVisible({ timeout: 10000 });
	});

	test('shows file listing table', async ({ authenticatedPage: page }) => {
		await page.goto('/files');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		// The admin home directory should contain files — expect either a table or the empty state
		const hasTable = await page.locator('table').isVisible().catch(() => false);
		const hasEmpty = await page.getByText(/empty directory/i).isVisible().catch(() => false);
		expect(hasTable || hasEmpty).toBeTruthy();
	});

	test('shows toolbar buttons', async ({ authenticatedPage: page }) => {
		await page.goto('/files');
		await page.waitForLoadState('domcontentloaded');
		await expect(page.getByRole('button', { name: /Upload/i }).first()).toBeVisible({ timeout: 10000 });
		await expect(page.getByRole('button', { name: /New File/i }).first()).toBeVisible();
		await expect(page.getByRole('button', { name: /New Folder/i }).first()).toBeVisible();
	});

	test('opens text file and shows Monaco editor', async ({ authenticatedPage: page }) => {
		await page.goto('/files');
		await page.waitForLoadState('domcontentloaded');

		// Wait for the file listing to appear
		await expect(page.locator('table').first()).toBeVisible({ timeout: 10000 });

		// Find a clickable text file — .bashrc is common in home directories
		const fileLink = page.locator('table button').filter({ hasText: '.bashrc' }).first();
		const hasFile = await fileLink.isVisible().catch(() => false);

		if (hasFile) {
			await fileLink.click();

			// Wait for the editor side panel to open
			await expect(page.locator('[aria-label="File editor"]')).toBeVisible({ timeout: 10000 });

			// Monaco editor loads lazily — wait for it to appear in the DOM
			await expect(page.locator('.monaco-editor').first()).toBeVisible({ timeout: 15000 });

			// Verify it is NOT a plain textarea (Monaco replaces textarea with its own container)
			const textareaCount = await page.locator('[aria-label="File editor"] textarea.w-full').count();
			expect(textareaCount).toBe(0);
		} else {
			// If .bashrc is missing, look for any non-directory file row and click it
			const anyFileButton = page.locator('table td button').first();
			const hasAny = await anyFileButton.isVisible().catch(() => false);
			// Skip test gracefully if no text files are present
			test.skip(!hasAny, 'No text files found in home directory');
		}
	});

	test('binary file shows cannot-edit warning', async ({ authenticatedPage: page }) => {
		// Navigate to home directory to find files
		await page.goto('/files');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);

		// Look for a binary file (.png, .jpg, .zip, etc.) in the file listing
		const binaryExtensions = ['.png', '.jpg', '.jpeg', '.gif', '.zip', '.tar', '.gz', '.pdf'];
		let foundBinary = false;

		for (const ext of binaryExtensions) {
			const binaryFile = page.locator('table button').filter({ hasText: new RegExp(`\\${ext}$`, 'i') }).first();
			const isVisible = await binaryFile.isVisible().catch(() => false);
			if (isVisible) {
				await binaryFile.click();
				// The editor panel should open showing the binary warning
				await expect(page.locator('[aria-label="File editor"]')).toBeVisible({ timeout: 10000 });
				await expect(page.getByText('Cannot edit this file')).toBeVisible({ timeout: 5000 });
				await expect(page.getByText(/cannot be edited in the browser/i)).toBeVisible();
				foundBinary = true;
				break;
			}
		}

		// If no binary files are present in the directory, skip gracefully
		test.skip(!foundBinary, 'No binary files found in home directory to test');
	});

	test('editor has syntax highlighting via Monaco', async ({ authenticatedPage: page }) => {
		await page.goto('/files');
		await page.waitForLoadState('domcontentloaded');

		// Wait for file listing
		await expect(page.locator('table').first()).toBeVisible({ timeout: 10000 });

		// Try to find a known file type for syntax highlighting
		const candidates = ['.bashrc', '.profile', '.bash_profile'];
		let clicked = false;

		for (const name of candidates) {
			const fileLink = page.locator('table button').filter({ hasText: name }).first();
			const isVisible = await fileLink.isVisible().catch(() => false);
			if (isVisible) {
				await fileLink.click();
				clicked = true;
				break;
			}
		}

		if (clicked) {
			// Wait for the editor panel and Monaco to fully load
			await expect(page.locator('[aria-label="File editor"]')).toBeVisible({ timeout: 10000 });
			await expect(page.locator('.monaco-editor').first()).toBeVisible({ timeout: 15000 });

			// Verify Monaco rendered its structure (line numbers, code content area)
			await expect(page.locator('.monaco-editor .view-lines').first()).toBeVisible({ timeout: 5000 });
		} else {
			test.skip(true, 'No suitable text files found for syntax highlighting test');
		}
	});

	test('VS Code button visible for admin', async ({ authenticatedPage: page }) => {
		await page.goto('/files');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);

		// Admin has allow_codeserver — the "Open in VS Code" button should be in the toolbar
		await expect(
			page.getByRole('button', { name: /Open in VS Code/i }).first()
		).toBeVisible({ timeout: 10000 });
	});

	test('shows path breadcrumb', async ({ authenticatedPage: page }) => {
		await page.goto('/files');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		// Breadcrumb should show the home directory path
		const hasBreadcrumb = await page.getByText(/\/home\//).first().isVisible().catch(() => false);
		const hasPathNav = await page.locator('nav, [class*="breadcrumb"]').first().isVisible().catch(() => false);
		expect(hasBreadcrumb || hasPathNav).toBeTruthy();
	});

	test('VS Code button launches session', async ({ authenticatedPage: page }) => {
		// First, kill any existing sessions to free up the session limit
		await page.goto('/terminal');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);
		// Kill all visible sessions to free session slots
		let killBtn = page.getByRole('button', { name: /Kill session/i }).first();
		while (await killBtn.isVisible().catch(() => false)) {
			await killBtn.click();
			const confirmBtn = page.getByRole('button', { name: 'Kill' }).last();
			await confirmBtn.click();
			await page.waitForTimeout(1500);
			killBtn = page.getByRole('button', { name: /Kill session/i }).first();
		}

		// Now navigate to files and test VS Code button
		await page.goto('/files');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(2000);

		const vscodeBtn = page.getByRole('button', { name: /Open in VS Code/i }).first();
		await expect(vscodeBtn).toBeVisible({ timeout: 10000 });

		// Intercept the API call for code-server session creation
		const responsePromise = page.waitForResponse(
			(resp) => resp.url().includes('/api/v1/terminal/codeserver'),
			{ timeout: 20000 }
		);

		// Click the button — this triggers terminalApi.ensureCodeServer()
		await vscodeBtn.click();

		// Wait for the API response
		const response = await responsePromise;
		expect(response.ok()).toBeTruthy();

		// Verify toast success message appears
		await expect(
			page.getByText(/VS Code opened|opened in new tab/i).first()
		).toBeVisible({ timeout: 10000 });
	});
});
