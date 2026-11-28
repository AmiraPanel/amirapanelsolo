import adapter from '@sveltejs/adapter-static';

// The browser demo (VITE_DEMO=1, scripts/build-solo-demo.sh) builds next to the panel.
const out = process.env.VITE_DEMO === '1' ? 'build-demo' : 'build';

/** @type {import('@sveltejs/kit').Config} */
const config = {
	kit: {
		adapter: adapter({
			pages: out,
			assets: out,
			fallback: 'index.html',
			precompress: false,
			strict: false
		})
	}
};

export default config;
