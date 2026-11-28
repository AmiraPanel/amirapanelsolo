// Cloudflare Zero Trust: Tunnel (cloudflared), Access, real visitor IPs.
// Admin only. Same contract (paths and JSON shapes) as Amira Pro's
// frontends/pro/src/lib/api/cloudflare-zero-trust.ts; served by backend/amira-solo.
import { api } from './client';

const BASE = '/admin/cloudflare/zt';

/** One feature's token permission probe. */
export interface ZtPermission {
	/** Every probe answered (the token can use the feature). */
	ok: boolean;
	/** Cloudflare permission names the token lacks, e.g. "Account → Cloudflare Tunnel: Edit". */
	missing: string[];
	/** What Cloudflare said when a probe failed (shown under the list). */
	detail: string | null;
}

export interface ZtAccount {
	id: string;
	name: string;
}

export interface ZtConnector {
	id: string;
	version: string | null;
	origin_ip: string | null;
	opened_at: string | null;
	/** Cloudflare data centre(s) of the connector's connections, e.g. "SIN, HKG". */
	colos: string[];
}

export type TunnelHealth = 'healthy' | 'degraded' | 'down' | 'inactive' | 'unknown';

export interface ZtTunnel {
	id: string;
	name: string;
	account_id: string;
	/** The panel created it (and may delete it in Cloudflare on removal). */
	created_by_panel: boolean;
	/** Cloudflare's view: healthy/degraded/down/inactive; unknown when the API is unreachable. */
	status: TunnelHealth;
	connectors: ZtConnector[];
	/** cloudflared's local readiness endpoint (127.0.0.1): null when it does not answer. */
	local_ready: boolean | null;
	local_connections: number | null;
	/** Public 80/443 closed in the firewall; sites only reachable through the tunnel. */
	tunnel_only: boolean;
	/** The panel's direct ports (panel, code editor) closed too. */
	tunnel_only_panel: boolean;
	/** CNAME target for routed hostnames: `<id>.cfargotunnel.com`. */
	cname_target: string;
}

export interface ZtCloudflared {
	installed: boolean;
	version: string | null;
	/** Version the panel installs (pinned, sha256-checked). */
	pinned_version: string;
	service_active: boolean;
}

export interface ZtRealIp {
	/** nginx and the panel use CF-Connecting-IP from Cloudflare addresses. */
	enabled: boolean;
	ranges_v4: number;
	ranges_v6: number;
	/** When the list was last fetched from cloudflare.com; null = built-in list. */
	fetched_at: string | null;
	source: 'cloudflare' | 'builtin';
	/** The web server's trusted-proxy configuration matches the list. */
	web_server_applied: boolean;
	/** Loopback (cloudflared) is trusted too — only while a tunnel is set up. */
	trusts_tunnel: boolean;
}

export interface ZtStatus {
	token: { configured: boolean; source: 'account' | 'server' | null; hint: string | null };
	accounts: ZtAccount[];
	permissions: { tunnel: ZtPermission; access: ZtPermission; dns: ZtPermission } | null;
	cloudflared: ZtCloudflared;
	tunnel: ZtTunnel | null;
	real_ip: ZtRealIp;
}

export type RouteKind = 'site' | 'panel' | 'webmail' | 'code_editor' | 'custom';
export type RouteOrigin = 'auto' | 'http' | 'https';

export interface ZtRoute {
	id: string;
	hostname: string;
	kind: RouteKind;
	domain_id: string | null;
	/** cloudflared ingress service, e.g. "https://127.0.0.1:443". */
	service: string;
	origin_server_name: string | null;
	no_tls_verify: boolean;
	zone_id: string | null;
	zone_name: string | null;
	dns_record_id: string | null;
	/** The panel created the CNAME (and removes it with the route). */
	dns_created: boolean;
	/** An A/AAAA record that pointed at this server was replaced (restored when the route is removed). */
	replaced_records: { type: string; content: string; proxied: boolean }[];
	status: 'active' | 'pending' | 'error';
	last_error: string | null;
	updated_at: string;
}

export type DnsState =
	| 'ok' // CNAME to this tunnel already there
	| 'missing' // nothing at that name: the CNAME can be created
	| 'points_here' // A/AAAA to this server: replacing needs confirmation
	| 'other_tunnel' // CNAME to another Cloudflare Tunnel: moving needs confirmation
	| 'conflict' // something else (another target): left unchanged
	| 'no_zone'; // the hostname's zone is not in the token's Cloudflare account

export interface ZtRouteCandidate {
	hostname: string;
	kind: RouteKind;
	domain_id: string | null;
	/** Owner's username (Pro only; always null on Solo). */
	owner: string | null;
	/** The site has a certificate on this server (origin = https://127.0.0.1:443). */
	ssl: boolean;
	zone: { id: string; name: string } | null;
	dns: { state: DnsState; current: { type: string; content: string; proxied: boolean }[] };
	route: ZtRoute | null;
	/** False when this kind cannot be served through the tunnel yet; see reason. */
	supported: boolean;
	reason: string | null;
}

export interface ZtRoutes {
	candidates: ZtRouteCandidate[];
	routes: ZtRoute[];
	/** Ingress rules in the tunnel the panel does not manage (kept untouched). */
	unmanaged_rules: { hostname: string | null; path: string | null; service: string }[];
}

export interface RouteRequest {
	hostname: string;
	enabled: boolean;
	origin?: RouteOrigin;
	/** Allow replacing A/AAAA records that point at this server with the tunnel CNAME. */
	replace_records?: boolean;
	/** Required for custom hostnames: the local service, e.g. "http://127.0.0.1:8080". */
	service?: string;
}

export interface RoutePreview {
	hostname: string;
	enabled: boolean;
	/** Plain-language list of what will happen. */
	actions: string[];
	warnings: string[];
	/** The A/AAAA records pointing here must be replaced: ask, then send replace_records=true. */
	needs_replace_confirmation: boolean;
	/** The route cannot be applied (e.g. foreign record, no zone); actions explain why. */
	blocked: boolean;
	ingress_rule: { hostname: string; service: string; originRequest?: Record<string, unknown> } | null;
}

export interface RouteResult {
	route: ZtRoute | null;
	notes: string[];
}

export interface TunnelOnlyPreview {
	enabled: boolean;
	can_enable: boolean;
	/** Why it cannot be enabled (no tunnel, connector down, panel not routed…). */
	blockers: string[];
	/** Sites still served only directly: they go offline when 80/443 close. */
	unrouted: string[];
	will_close: string[];
	will_keep: string[];
	panel_routed: boolean;
	warnings: string[];
}

export interface ZtAccessPolicy {
	id: string | null;
	name: string;
	decision: string;
	/** Human summary: "emails: a@x, b@y; email domain: example.com; login: One-time PIN". */
	include: string;
}

export interface ZtAccessApp {
	id: string;
	name: string;
	domain: string;
	aud: string;
	type: string;
	policies: ZtAccessPolicy[];
	/** Created by this panel (it may remove it). */
	managed: boolean;
	/** "panel" | "webmail" | "code_editor" | "site" when the domain is one of this server's hostnames. */
	matches: RouteKind | null;
	/** Bypass apps the panel created for MCP/webhooks/ACME under this hostname. */
	bypass_paths: string[];
}

export interface ZtIdentityProvider {
	id: string;
	name: string;
	type: string;
}

export interface ZtAccess {
	/** `<team>.cloudflareaccess.com`; null when Zero Trust is not set up in the account. */
	team_domain: string | null;
	identity_providers: ZtIdentityProvider[];
	apps: ZtAccessApp[];
	/** The panel rejects requests without a valid Access token (except machine paths). */
	enforce_panel: boolean;
	/** The panel hostname is protected by an Access app the panel knows. */
	enforce_available: boolean;
	/** This very request carried a valid Cf-Access-Jwt-Assertion for the panel app. */
	request_has_access_jwt: boolean;
	/** Paths kept reachable without Access when bypass is on. */
	machine_paths: string[];
	/** Shell command (run on the server) that turns enforcement off again. */
	recovery_command?: string | null;
}

export interface AccessRequest {
	hostname: string;
	/** Optional path ("/wp-admin"); empty = whole hostname. */
	path?: string;
	emails: string[];
	email_domains: string[];
	one_time_pin: boolean;
	idp_ids: string[];
	/** e.g. "24h", "30m", "168h". */
	session_duration: string;
	/** Keep MCP, deploy webhooks, OAuth and ACME paths reachable (panel hostnames). */
	bypass_machine_paths: boolean;
}

export interface AccessPreview {
	actions: string[];
	warnings: string[];
	blocked: boolean;
}

export interface AccessResult {
	app: ZtAccessApp;
	notes: string[];
}

export const cloudflareZeroTrustApi = {
	status: () => api.get<ZtStatus>(`${BASE}/status`),

	// Tunnel
	createTunnel: (req: { name: string; account_id: string; existing_tunnel_id?: string }) =>
		api.post<ZtStatus>(`${BASE}/tunnel`, req),
	listRemoteTunnels: (accountId: string) =>
		api.get<{ id: string; name: string; status: string; created_at: string }[]>(
			`${BASE}/tunnels?account_id=${encodeURIComponent(accountId)}`
		),
	restartTunnel: () => api.post<ZtStatus>(`${BASE}/tunnel/restart`, {}),
	removeTunnel: (deleteRemote: boolean) =>
		api.del<{ removed: boolean; notes: string[] }>(`${BASE}/tunnel`, { delete_remote: deleteRemote }),

	// Hostname routes
	routes: () => api.get<ZtRoutes>(`${BASE}/routes`),
	previewRoute: (req: RouteRequest) => api.post<RoutePreview>(`${BASE}/routes/preview`, req),
	applyRoute: (req: RouteRequest) => api.post<RouteResult>(`${BASE}/routes`, req),

	// Tunnel-only mode
	tunnelOnlyPreview: () => api.get<TunnelOnlyPreview>(`${BASE}/tunnel-only`),
	setTunnelOnly: (req: { enabled: boolean; include_panel_ports: boolean; confirm: boolean }) =>
		api.post<TunnelOnlyPreview>(`${BASE}/tunnel-only`, req),

	// Access
	access: () => api.get<ZtAccess>(`${BASE}/access`),
	previewAccess: (req: AccessRequest) => api.post<AccessPreview>(`${BASE}/access/preview`, req),
	protect: (req: AccessRequest) => api.post<AccessResult>(`${BASE}/access`, req),
	unprotect: (appId: string) => api.del<{ removed: boolean; notes: string[] }>(`${BASE}/access/${appId}`),
	setEnforce: (enabled: boolean) => api.put<ZtAccess>(`${BASE}/access/enforce`, { enabled }),

	// Real visitor IPs
	setRealIp: (enabled: boolean) => api.put<ZtRealIp>(`${BASE}/real-ip`, { enabled }),
	refreshRealIp: () => api.post<ZtRealIp>(`${BASE}/real-ip/refresh`, {})
};
