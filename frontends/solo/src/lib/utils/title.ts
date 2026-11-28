import { get } from 'svelte/store';
import { branding } from '$lib/stores/branding';

/** Last-resort panel name when branding has not loaded and none is configured. */
const FALLBACK_PANEL_NAME = 'Amira Solo';

/**
 * Build a document title for a page section, suffixed with the configured
 * panel name from the branding store — never a hardcoded product/company name.
 *
 * `pageTitle('Domains')` → `"Domains · Acme Panel"`
 *
 * Pass `panelName` (typically `$branding.panel_name` from a component) to make
 * the title reactive to branding loading in; omitted, the current store value
 * is read once.
 */
export function pageTitle(section: string, panelName?: string | null): string {
	const name = (panelName ?? get(branding).panel_name)?.trim() || FALLBACK_PANEL_NAME;
	return `${section} · ${name}`;
}
