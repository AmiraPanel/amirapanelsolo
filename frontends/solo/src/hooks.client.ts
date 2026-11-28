import type { HandleClientError } from '@sveltejs/kit';

export const handleError: HandleClientError = ({ error, status, message }) => {
	console.error('Client error:', { status, message, error });

	return {
		message: status === 404 ? 'Page not found' : 'An unexpected error occurred'
	};
};

// The browser demo answers every API request in the browser (VITE_DEMO=1
// builds only; in any other build this is dead code and not bundled).
export async function init() {
	if (import.meta.env.VITE_DEMO === '1') {
		const { installDemo } = await import('$lib/demo/mock');
		await installDemo();
	}
}
