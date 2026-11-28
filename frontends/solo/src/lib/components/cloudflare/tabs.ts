/**
 * Tabs of the Cloudflare page (`/admin/cloudflare`). Each tab is its own
 * component and receives `CloudflareTabProps` (components that need none
 * may ignore them). Add a tab by appending an entry here.
 */
import type { Component } from 'svelte';
import ZonesTab from './zones-tab.svelte';
import TokenTab from './token-tab.svelte';
import TunnelTab from './tunnel-tab.svelte';
import AccessTab from './access-tab.svelte';
import RealIpCard from './real-ip-card.svelte';

export interface CloudflareTabProps {
	/** The global Cloudflare token is saved (Settings → DNS). */
	tokenSet: boolean;
}

export interface CloudflareTab {
	value: string;
	label: string;
	// eslint-disable-next-line @typescript-eslint/no-explicit-any
	component: Component<any>;
}

export const cloudflareTabs: CloudflareTab[] = [
	{ value: 'zones', label: 'Zones', component: ZonesTab },
	{ value: 'token', label: 'Token', component: TokenTab },
	// Zero Trust.
	{ value: 'tunnel', label: 'Tunnel', component: TunnelTab },
	{ value: 'access', label: 'Access', component: AccessTab },
	{ value: 'real-ip', label: 'Real visitor IPs', component: RealIpCard }
];
