import { test as base, expect as pwExpect, type Page } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Session reuse. The panel rate-limits /auth/login to 5 requests per minute
 * per IP, so logging in inside every test throttles the suite. The first
 * test logs in through the UI and saves the browser storage state (the
 * HttpOnly refresh cookie); later tests start from that state and only fall
 * back to the login form if the session is gone. The refresh cookie rotates
 * on use, so the state is re-saved after every test.
 */
const STATE_FILE = path.join(path.dirname(fileURLToPath(import.meta.url)), '.auth', 'admin.json');

/**
 * Test configuration comes exclusively from environment variables.
 * There are intentionally NO defaults: falling back to a real host or
 * credential could cause the test suite to run against production.
 */
function requireEnv(name: string): string {
	const value = process.env[name];
	if (!value) {
		throw new Error(
			`Missing required environment variable ${name}. ` +
				`Set SOLO_TEST_BASE_URL, SOLO_TEST_ADMIN_EMAIL and SOLO_TEST_ADMIN_PASSWORD ` +
				`to point the Playwright tests at a disposable test instance before running them.`
		);
	}
	return value;
}

export const ADMIN_EMAIL = requireEnv('SOLO_TEST_ADMIN_EMAIL');
export const ADMIN_PASSWORD = requireEnv('SOLO_TEST_ADMIN_PASSWORD');
export const API_BASE = requireEnv('SOLO_TEST_BASE_URL') + '/api/v1';

export async function login(page: Page) {
	await page.goto('/login');
	await page.getByLabel('Email').fill(ADMIN_EMAIL);
	await page.getByLabel('Password').fill(ADMIN_PASSWORD);
	await page.getByRole('button', { name: 'Sign In' }).click();
	await page.waitForURL('/');
	await page.waitForTimeout(2000);
}

/** Navigate to a path and wait for it to stabilize */
export async function navigateTo(page: Page, path: string) {
	await page.goto(path);
	await page.waitForLoadState('domcontentloaded');
	await page.waitForTimeout(2000);
}

/**
 * Many Solo pages (Laravel, PHP Tools, WordPress, Redirects, Hotlink
 * Protection, Directory Privacy, Apps, Error Pages) gate their whole body
 * behind a domain picker and keep their action buttons disabled until one is
 * chosen. The picker is a shadcn-svelte `Select` built on bits-ui: the trigger
 * is a plain <button> (aria-haspopup="listbox") whose accessible name is the
 * placeholder "Select a domain" / "Select a domain...", and the items carry
 * role="option". A few surfaces use a Button + DropdownMenu instead, whose
 * items carry role="menuitem" — both are handled here.
 *
 * Returns true when an option was actually picked. False means either no
 * picker was on screen (a domain is already selected, or the page has none)
 * or the instance has no domains to choose from.
 */
export async function selectFirstDomain(page: Page): Promise<boolean> {
	const trigger = page
		.getByRole('button', { name: /select a domain/i })
		.or(page.getByRole('combobox', { name: /select a domain/i }))
		.first();

	// `isVisible()` is non-waiting, so give the picker a moment to mount.
	try {
		await trigger.waitFor({ state: 'visible', timeout: 10000 });
	} catch {
		return false;
	}

	await trigger.click();

	const option = page.getByRole('option').or(page.getByRole('menuitem')).first();
	try {
		await option.waitFor({ state: 'visible', timeout: 5000 });
	} catch {
		// No domains on this instance — close the popover so it does not cover
		// the assertions that follow.
		await page.keyboard.press('Escape').catch(() => undefined);
		return false;
	}

	await option.click();
	// The page refetches per-domain data once the selection lands.
	await page.waitForTimeout(1500);
	return true;
}

/** Returns true if viewport is mobile-sized (sidebar collapsed) */
export function isMobile(page: Page): boolean {
	const vp = page.viewportSize();
	return !!vp && vp.width < 768;
}

async function saveState(page: Page) {
	try {
		fs.mkdirSync(path.dirname(STATE_FILE), { recursive: true });
		// Persist cookies only: localStorage carries UI state (collapsed
		// sidebar, dismissed banners, theme) that must not leak between tests.
		const state = await page.context().storageState();
		fs.writeFileSync(STATE_FILE, JSON.stringify({ cookies: state.cookies, origins: [] }));
	} catch {
		// Context may already be closed (e.g. the test logged out); ignore.
	}
}

export const test = base.extend<{ authenticatedPage: Page }>({
	storageState: async ({}, use) => {
		await use(fs.existsSync(STATE_FILE) ? STATE_FILE : undefined);
	},
	authenticatedPage: async ({ page }, use) => {
		// Many specs call `goto(...)` and then use a non-waiting `isVisible()`
		// straight after `domcontentloaded`. A full navigation re-boots the SPA,
		// which first has to exchange the refresh cookie for an access token
		// before it can render anything, so give every navigation time to settle.
		const rawGoto = page.goto.bind(page);
		page.goto = (async (url: string, options?: Parameters<Page['goto']>[1]) => {
			const response = await rawGoto(url, options);
			// Wait for the app shell to mount (the SPA renders <main> only once
			// the session is restored). networkidle is unusable here: several
			// pages poll continuously.
			await page.locator('main').first().waitFor({ state: 'visible', timeout: 10000 }).catch(() => undefined);
			await page.waitForTimeout(750);
			return response;
		}) as Page['goto'];
		await page.goto('/');
		await page.waitForLoadState('domcontentloaded');
		await page.waitForTimeout(1500);
		if (page.url().includes('/login')) {
			await login(page);
		}
		await use(page);
		await saveState(page);
	}
});

/**
 * Cached API login for spec files that talk to the REST API directly.
 * The login endpoint allows 5 attempts/min per IP, so every API-level suite
 * must share one token instead of logging in per describe block.
 */
let cachedApiToken: { token: string; at: number } | null = null;
export async function apiToken(request: import('@playwright/test').APIRequestContext): Promise<string> {
	if (cachedApiToken && Date.now() - cachedApiToken.at < 10 * 60 * 1000) {
		return cachedApiToken.token;
	}
	const resp = await request.post(`${API_BASE}/auth/login`, {
		data: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD },
		ignoreHTTPSErrors: true
	});
	const body = await resp.json();
	if (!body.access_token) {
		throw new Error(`API login failed (${resp.status()}): ${JSON.stringify(body)}`);
	}
	cachedApiToken = { token: body.access_token, at: Date.now() };
	return body.access_token;
}

/** True when the AI assistant is enabled and has an API key on this instance. */
export async function aiConfigured(request: import('@playwright/test').APIRequestContext): Promise<boolean> {
	try {
		const token = await apiToken(request);
		const resp = await request.get(`${API_BASE}/admin/ai/settings`, {
			headers: { Authorization: `Bearer ${token}` },
			ignoreHTTPSErrors: true
		});
		if (!resp.ok()) return false;
		const s = await resp.json();
		return Boolean(s.enabled && s.api_key_configured);
	} catch {
		return false;
	}
}

export { pwExpect as expect };
