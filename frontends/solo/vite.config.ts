import tailwindcss from '@tailwindcss/vite';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

export default defineConfig({
	plugins: [tailwindcss(), sveltekit()],
	define: {
		// Build-time edition. PUBLIC_AMIRA_EDITION=community builds the AGPLv3
		// Community panel without the Solo Full pages (src/lib/edition.ts).
		__AMIRA_EDITION__: JSON.stringify(
			'community' // this repository builds only the Community edition
		)
	},
	optimizeDeps: {
		include: ['monaco-editor']
	}
});
