// See https://svelte.dev/docs/kit/types#app.d.ts
// for information about these interfaces
declare global {
	/** Build-time edition, set from PUBLIC_AMIRA_EDITION in vite.config.ts. */
	const __AMIRA_EDITION__: 'full' | 'community';

	namespace App {
		// interface Error {}
		// interface Locals {}
		// interface PageData {}
		// interface PageState {}
		// interface Platform {}
	}
}

export {};
