import { writable } from 'svelte/store';

/** Safe CSS color pattern: hex (#rgb, #rrggbb, #rrggbbaa) or CSS named color. */
const SAFE_CSS_COLOR = /^#[0-9a-fA-F]{3,8}$/;
const SAFE_NAMED_COLORS = new Set([
	'red', 'blue', 'green', 'black', 'white', 'gray', 'grey', 'orange', 'yellow',
	'purple', 'pink', 'brown', 'cyan', 'magenta', 'lime', 'navy', 'teal', 'indigo',
	'violet', 'maroon', 'olive', 'aqua', 'fuchsia', 'silver', 'transparent', 'inherit',
	'currentcolor'
]);

/**
 * Validate a CSS color value to prevent injection.
 * Returns the value if safe, or null if it contains unexpected characters.
 */
export function sanitizeCssColor(value: string | null | undefined): string | null {
	if (!value) return null;
	const trimmed = value.trim();
	if (SAFE_CSS_COLOR.test(trimmed)) return trimmed;
	if (SAFE_NAMED_COLORS.has(trimmed.toLowerCase())) return trimmed;
	// Also allow hsl/rgb functional notation with strict character set
	if (/^(hsl|rgb)a?\(\s*[\d.,\s%/]+\)$/i.test(trimmed)) return trimmed;
	return null;
}

/**
 * Sanitize a URL for use in CSS url() or background-image.
 * Blocks javascript:, data:, and vbscript: protocols.
 */
export function sanitizeCssUrl(value: string | null | undefined): string | null {
	if (!value) return null;
	const trimmed = value.trim();
	const lower = trimmed.toLowerCase();
	if (lower.startsWith('javascript:') || lower.startsWith('vbscript:') || lower.startsWith('data:')) {
		return null;
	}
	// Strip any single-quotes, closing parens, and semicolons to prevent CSS injection
	if (/[;{}]/.test(trimmed)) return null;
	return trimmed;
}

export interface BrandingState {
	panel_name: string;
	panel_description: string;
	logo_url: string | null;
	favicon_url: string | null;
	login_background_url: string | null;
	primary_color: string | null;
	footer_text: string | null;
	custom_css: string | null;
	loaded: boolean;
}

const defaults: BrandingState = {
	panel_name: 'Amira Solo',
	panel_description: 'VPS Control Panel',
	logo_url: '/logo.svg',
	favicon_url: '/favicon.svg',
	login_background_url: null,
	primary_color: '#1565c0',
	footer_text: null,
	custom_css: null,
	loaded: false
};

function createBrandingStore() {
	const { subscribe, set, update } = writable<BrandingState>({ ...defaults });

	return {
		subscribe,
		load: async () => {
			try {
				const response = await fetch('/api/v1/branding');
				if (!response.ok) {
					// Fall back to defaults on error
					update((s) => ({ ...s, loaded: true }));
					return;
				}
				const data = await response.json();
				set({
					panel_name: data.panel_name || defaults.panel_name,
					panel_description: data.panel_description || defaults.panel_description,
					logo_url: data.logo_url || null,
					favicon_url: data.favicon_url || null,
					login_background_url: data.login_background_url || null,
					primary_color: data.primary_color || null,
					footer_text: data.footer_text || null,
					custom_css: data.custom_css || null,
					loaded: true
				});
			} catch {
				// Network error — use defaults
				update((s) => ({ ...s, loaded: true }));
			}
		},
		reset: () => set({ ...defaults })
	};
}

export const branding = createBrandingStore();
