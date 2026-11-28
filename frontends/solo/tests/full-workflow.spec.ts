import type { Locator, Page } from '@playwright/test';
import { test, expect } from './fixtures';

/**
 * End-to-end hosting workflow for Amira **Solo**.
 *
 * Solo is single-user: there are no plans, no accounts and no reseller layer
 * (those are Pro concepts, which is what this spec used to exercise). The real
 * Solo workflow is:
 *
 *   domain -> file -> database -> email account
 *
 * and then the same list torn down in reverse so the live box is left exactly
 * as it was found. Teardown runs in a `finally` and is best-effort per
 * resource: if the body failed, that failure is what surfaces; teardown
 * problems are only reported when the body succeeded.
 */
const BASE_DOMAIN = 'example.com';
const E2E_DOMAIN = `e2etest.${BASE_DOMAIN}`;
const E2E_DB_SUFFIX = 'e2etest';
const E2E_EMAIL_LOCAL = 'e2etest';
// On the domain this test creates, so it also works on a fresh server.
const E2E_EMAIL = `${E2E_EMAIL_LOCAL}@${E2E_DOMAIN}`;
const E2E_FILE = 'e2e-workflow.txt';
const E2E_SECRET = 'E2eWorkflow2024!';

const ERROR_TOAST = '[data-sonner-toast][data-type="error"]';

/** Remove any lingering toasts so a later check cannot read a stale one. */
async function clearToasts(page: Page) {
	await page
		.locator('[data-sonner-toast]')
		.evaluateAll((nodes) => nodes.forEach((n) => n.remove()))
		.catch(() => undefined);
}

/**
 * Wait for a create action to either land (its result becomes visible) or fail
 * (the page raises an error toast). On failure, throw with the server's own
 * message instead of a generic locator timeout, so a broken backend is
 * obvious from the report.
 */
async function expectCreated(page: Page, what: string, result: Locator, timeout = 45000) {
	const ok = result
		.first()
		.waitFor({ state: 'visible', timeout })
		.then(() => 'ok' as const);
	const bad = page
		.locator(ERROR_TOAST)
		.first()
		.waitFor({ state: 'visible', timeout })
		.then(() => 'error' as const);

	const outcome = await Promise.race([ok, bad]).catch(() => 'timeout' as const);
	if (outcome === 'ok') return;

	const message =
		outcome === 'error'
			? ((await page.locator(ERROR_TOAST).last().innerText().catch(() => null))?.trim() ??
				'unknown error')
			: `nothing appeared and no error toast was raised within ${timeout}ms`;
	throw new Error(`${what} failed: ${message}`);
}

/** Click the destructive confirm button in the shared ConfirmDialog. */
async function confirmAlertDialog(page: Page) {
	const dialog = page.getByRole('alertdialog');
	await dialog.waitFor({ state: 'visible', timeout: 10000 });
	await dialog.getByRole('button', { name: /^(Delete|Deleting)/ }).click();
	await page.waitForTimeout(2500);
}

test.describe('Full E2E Workflow', () => {
	test('domain -> file -> database -> email, then full teardown', async ({
		authenticatedPage: page
	}) => {
		test.setTimeout(300000);

		const teardownProblems: string[] = [];
		let dbFullName: string | null = null;

		try {
			// ── 1. Create the subdomain ──────────────────────────────────────
			await test.step(`create domain ${E2E_DOMAIN}`, async () => {
				await page.goto('/domains');
				await expect(page.getByRole('heading', { name: 'Domains', level: 1 })).toBeVisible();
				await page.waitForTimeout(1500);

				const row = page.getByRole('row', { name: new RegExp(E2E_DOMAIN) });
				if (await row.first().isVisible().catch(() => false)) {
					// Left over from an interrupted run — reuse it; teardown removes it.
					return;
				}

				await clearToasts(page);
				await page.getByRole('button', { name: 'Add Domain' }).first().click();

				const dialog = page.getByRole('dialog');
				await expect(dialog).toBeVisible();
				await dialog.locator('input#domain-name').fill(E2E_DOMAIN);

				// Domain Type -> Subdomain. The trigger's label is the current type.
				await dialog.locator('button[aria-haspopup="listbox"]').first().click();
				await page.getByRole('option', { name: 'Subdomain', exact: true }).click();
				await page.waitForTimeout(300);

				await dialog.getByRole('button', { name: 'Create Domain' }).click();

				// Domain creation is the step most likely to be broken on the box
				// (sudoers). Fail loudly with the server's error text.
				await expectCreated(page, `creating domain ${E2E_DOMAIN}`, row);
			});

			// ── 2. Open the domain detail page ───────────────────────────────
			await test.step('open the domain detail page', async () => {
				await page.goto('/domains');
				await page.waitForTimeout(1500);
				const row = page.getByRole('row', { name: new RegExp(E2E_DOMAIN) }).first();
				await row.getByRole('button', { name: 'Open menu' }).click();
				await page.getByRole('menuitem', { name: 'View' }).click();

				await page.waitForURL(/\/domains\/[0-9a-f-]+/, { timeout: 15000 });
				await expect(page.getByRole('heading', { name: E2E_DOMAIN, level: 1 })).toBeVisible({
					timeout: 15000
				});
				await expect(page.getByRole('tab', { name: 'Settings' })).toBeVisible();
			});

			// ── 3. Create a file in the file manager ─────────────────────────
			await test.step(`create file ${E2E_FILE}`, async () => {
				// Work inside the new domain's document root (the file-manager root
				// is /home, where the panel refuses to create files).
				await page.goto(`/files?path=${encodeURIComponent(`/usr_admin/public_html/${E2E_DOMAIN}`)}`);
				await expect(
					page.getByRole('heading', { name: 'File Manager', level: 1 })
				).toBeVisible();
				await page.waitForTimeout(1500);

				await clearToasts(page);
				await page.getByRole('button', { name: 'New File' }).first().click();
				const dialog = page.getByRole('dialog');
				await expect(dialog).toBeVisible();
				await dialog.locator('input#new-file-name').fill(E2E_FILE);
				await dialog.locator('textarea#new-file-content').fill('amira solo e2e workflow');
				await dialog.getByRole('button', { name: 'Create File' }).click();

				await expectCreated(
					page,
					`creating file ${E2E_FILE}`,
					page.getByRole('button', { name: E2E_FILE, exact: true }),
					30000
				);
			});

			// ── 4. Create a MySQL database ───────────────────────────────────
			await test.step(`create database ${E2E_DB_SUFFIX}`, async () => {
				await page.goto('/databases');
				await expect(page.getByRole('heading', { name: 'Databases', level: 1 })).toBeVisible();
				await page.waitForTimeout(1500);

				await clearToasts(page);
				await page.getByRole('button', { name: 'Create Database' }).first().click();
				const dialog = page.getByRole('dialog');
				await expect(dialog).toBeVisible();
				// The name field is prefixed with the system username by the UI,
				// so the real database is <system_username>_e2etest.
				await dialog.locator('input#create-db-name').fill(E2E_DB_SUFFIX);
				await dialog.locator('input#create-db-password').fill(E2E_SECRET);
				await dialog.getByRole('button', { name: 'Create Database' }).click();

				const cell = page.getByRole('cell', { name: new RegExp(`${E2E_DB_SUFFIX}$`) });
				await expectCreated(page, `creating database ${E2E_DB_SUFFIX}`, cell, 30000);
				dbFullName = (await cell.first().innerText()).trim();
			});

			// ── 5. Create an email account ───────────────────────────────────
			await test.step(`create email account ${E2E_EMAIL}`, async () => {
				await page.goto('/email');
				await expect(
					page.getByRole('heading', { name: 'Email Accounts', level: 1 })
				).toBeVisible();
				await page.waitForTimeout(1500);

				await clearToasts(page);
				await page.getByRole('button', { name: 'Create Account' }).first().click();
				const dialog = page.getByRole('dialog');
				await expect(dialog).toBeVisible();
				await expect(dialog.getByText('Create Email Account')).toBeVisible();

				// Domain picker inside the dialog: pin it to the test's domain so the
				// mailbox does not depend on which domain happens to be first.
				await dialog.locator('button[aria-haspopup="listbox"]').first().click();
				await page.getByRole('option', { name: E2E_DOMAIN, exact: true }).first().click();
				await page.waitForTimeout(300);

				await dialog.locator('input#email-local').fill(E2E_EMAIL_LOCAL);
				await dialog.locator('input#email-password').fill(E2E_SECRET);
				await dialog.locator('input#email-quota').fill('100');
				await dialog.getByRole('button', { name: 'Create Account' }).click();

				await expectCreated(
					page,
					`creating email account ${E2E_EMAIL}`,
					page.getByRole('cell', { name: E2E_EMAIL, exact: true }),
					30000
				);
			});
		} finally {
			// ── Teardown, in reverse order: email -> database -> file -> domain
			await teardown('email account', teardownProblems, async () => {
				await page.goto('/email');
				await page.waitForTimeout(1500);
				const row = page.getByRole('row', { name: new RegExp(E2E_EMAIL) }).first();
				if (!(await row.isVisible().catch(() => false))) return;
				await row.getByRole('button', { name: 'Delete' }).click();
				await confirmAlertDialog(page);
				await expect(page.getByRole('cell', { name: E2E_EMAIL, exact: true })).toHaveCount(0, {
					timeout: 30000
				});
			});

			await teardown('database', teardownProblems, async () => {
				await page.goto('/databases');
				await page.waitForTimeout(1500);
				const cell = page.getByRole('cell', { name: new RegExp(`${E2E_DB_SUFFIX}$`) }).first();
				if (!(await cell.isVisible().catch(() => false))) return;
				const name = dbFullName ?? (await cell.innerText()).trim();
				await page.getByRole('button', { name: `Delete ${name}` }).first().click();
				await confirmAlertDialog(page);
				await expect(page.getByRole('cell', { name, exact: true })).toHaveCount(0, {
					timeout: 30000
				});
			});

			await teardown('file', teardownProblems, async () => {
				await page.goto(`/files?path=${encodeURIComponent(`/usr_admin/public_html/${E2E_DOMAIN}`)}`);
				await page.waitForTimeout(1500);
				const domainDir = page.getByRole('button', { name: E2E_DOMAIN, exact: true }).first();
				if (await domainDir.isVisible().catch(() => false)) {
					await domainDir.click();
					await page.waitForTimeout(2000);
				}
				const fileBtn = page.getByRole('button', { name: E2E_FILE, exact: true });
				if (!(await fileBtn.first().isVisible().catch(() => false))) return;
				await page
					.getByRole('row', { name: new RegExp(E2E_FILE) })
					.first()
					.getByRole('button', { name: 'Actions' })
					.click();
				await page.getByRole('menuitem', { name: 'Delete' }).click();
				await confirmAlertDialog(page);
				await expect(fileBtn).toHaveCount(0, { timeout: 30000 });
			});

			await teardown('domain', teardownProblems, async () => {
				await page.goto('/domains');
				await page.waitForTimeout(1500);
				const row = page.getByRole('row', { name: new RegExp(E2E_DOMAIN) });
				if (!(await row.first().isVisible().catch(() => false))) return;
				await row.first().getByRole('button', { name: 'Open menu' }).click();
				await page.getByRole('menuitem', { name: 'Delete' }).click();
				await confirmAlertDialog(page);
				await expect(row).toHaveCount(0, { timeout: 60000 });
			});
		}

		// Only reached when the workflow itself passed.
		expect(
			teardownProblems,
			`teardown left resources behind:\n${teardownProblems.join('\n')}`
		).toEqual([]);
	});
});

/** Run a teardown step; record (never throw) its failure. */
async function teardown(what: string, sink: string[], fn: () => Promise<void>) {
	try {
		await fn();
	} catch (err) {
		sink.push(`failed to delete ${what}: ${err instanceof Error ? err.message : String(err)}`);
	}
}
