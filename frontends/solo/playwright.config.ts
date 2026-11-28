import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
	testDir: './tests',
	timeout: 60000,
	expect: { timeout: 10000 },
	fullyParallel: false,
	workers: 1,
	retries: 1,
	reporter: [['html', { open: 'never' }], ['list']],
	use: {
		// No fallback host on purpose: tests must never default to a real server.
		// tests/fixtures.ts throws with a clear message if this is unset.
		baseURL: process.env.SOLO_TEST_BASE_URL,
		ignoreHTTPSErrors: true,
		screenshot: 'only-on-failure',
		trace: 'on-first-retry',
		video: 'on-first-retry'
	},
	projects: [
		{
			name: 'chromium',
			use: {
				...devices['Desktop Chrome'],
				viewport: { width: 1280, height: 720 }
			}
		},
		{
			name: 'mobile',
			use: {
				...devices['Pixel 7'],
				viewport: { width: 375, height: 812 }
			},
			testMatch: /mobile\.spec\.ts/
		}
	]
});
