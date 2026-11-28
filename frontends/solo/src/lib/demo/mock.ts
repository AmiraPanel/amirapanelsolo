// Browser demo (demo.amirapanel.com). Only built with VITE_DEMO=1: the
// hooks.client import is dead code in every other build.
//
// Every /api request is answered here, in the visitor's browser, from data
// recorded on a real Solo server (demo/record.mjs + demo/scrub.py). Changes
// (create, edit, delete) are kept in memory, so the panel behaves as it would
// until the page is reloaded. Nothing ever reaches a server.


interface Recorded {
	status: number;
	body: unknown;
}
interface DemoFile {
	recorded_at: string;
	responses: Record<string, Recorded>;
}

type Role = 'owner';
const ROLE_KEY = 'amira_demo_role';
const API = '/api/v1';
const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/;
const PUBLIC = ['/setup/status', '/branding', '/branding/panel-urls'];

let nativeFetch: typeof fetch;
let role: Role | null = null;
const loaded = new Map<Role, Map<string, Recorded>>();

function readRole(): Role | null {
	try {
		const r = sessionStorage.getItem(ROLE_KEY);
		return r === 'owner' ? r : null;
	} catch {
		return null;
	}
}

function writeRole(r: Role | null) {
	role = r;
	try {
		if (r) sessionStorage.setItem(ROLE_KEY, r);
		else sessionStorage.removeItem(ROLE_KEY);
	} catch {
		// Without storage the demo still works until the next reload.
	}
}

/** Moves every timestamp forward by the time since recording, so "5 minutes ago" stays true. */
function shiftTimes(value: unknown, delta: number): unknown {
	if (typeof value === 'string') {
		if (!ISO.test(value)) return value;
		const t = Date.parse(value);
		return Number.isNaN(t) ? value : new Date(t + delta).toISOString();
	}
	if (Array.isArray(value)) return value.map((v) => shiftTimes(v, delta));
	if (value && typeof value === 'object') {
		const out: Record<string, unknown> = {};
		for (const [k, v] of Object.entries(value)) out[k] = shiftTimes(v, delta);
		return out;
	}
	return value;
}

async function data(r: Role): Promise<Map<string, Recorded>> {
	const have = loaded.get(r);
	if (have) return have;
	const res = await nativeFetch(`/demo-data/${r}.json`);
	const file = (await res.json()) as DemoFile;
	const delta = Date.now() - Date.parse(file.recorded_at);
	const map = new Map<string, Recorded>();
	for (const [k, v] of Object.entries(file.responses)) {
		map.set(k, { status: v.status, body: shiftTimes(v.body, delta) });
	}
	loaded.set(r, map);
	return map;
}

const clone = <T>(v: T): T => (v === undefined ? v : JSON.parse(JSON.stringify(v)));
const pathOf = (key: string) => key.split('?')[0];
const shape = (path: string) => path.replace(UUID, ':id');
const isId = (seg: string | undefined) => !!seg && (/^[0-9a-f-]{36}$/i.test(seg) || /^\d+$/.test(seg));

function json(body: unknown, status = 200): Response {
	if (status === 204) return new Response(null, { status });
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' }
	});
}

const notInDemo = (what = 'This') =>
	json({ error: `${what} is not available in the demo. Install Amira Panel to try it for real.` }, 400);

/** The array of records inside a response: the response itself or its one list field. */
function listOf(body: unknown): Record<string, unknown>[] | null {
	if (Array.isArray(body)) return body as Record<string, unknown>[];
	if (body && typeof body === 'object') {
		for (const v of Object.values(body)) {
			if (Array.isArray(v) && (v.length === 0 || (v[0] && typeof v[0] === 'object'))) {
				return v as Record<string, unknown>[];
			}
		}
	}
	return null;
}

function collections(store: Map<string, Recorded>, path: string) {
	const out: Record<string, unknown>[][] = [];
	for (const [k, v] of store) {
		if (pathOf(k) !== path || v.status >= 400) continue;
		const list = listOf(v.body);
		if (list) out.push(list);
	}
	return out;
}

function findItem(store: Map<string, Recorded>, parent: string, id: string) {
	for (const list of collections(store, parent)) {
		const item = list.find((x) => String(x.id) === id);
		if (item) return item;
	}
	return null;
}

/** A recorded response for the same kind of path (another record's id), re-pointed at this id. */
function sameShape(store: Map<string, Recorded>, path: string): Recorded | null {
	const want = shape(path);
	const ids = path.match(UUID) ?? [];
	for (const [k, v] of store) {
		const p = pathOf(k);
		if (p === path || shape(p) !== want || v.status >= 400) continue;
		const theirs = p.match(UUID) ?? [];
		let s = JSON.stringify(v.body);
		theirs.forEach((old, i) => {
			if (ids[i]) s = s.split(old).join(ids[i]);
		});
		return { status: v.status, body: JSON.parse(s) };
	}
	return null;
}

const SITE_LIST = /^\/domains\/([^/]+)\/([^/]+)$/;

/**
 * Where a site's list lives when it was never recorded on its own
 * (/domains/<id>/apps): the full list (/apps), whose items name their site.
 */
function siteLists(store: Map<string, Recorded>, path: string) {
	const m = path.match(SITE_LIST);
	if (!m) return null;
	const lists = collections(store, `/${m[2]}`).filter((l) => l.some((x) => 'domain_id' in x));
	return lists.length ? { id: m[1], lists } : null;
}

function get(store: Map<string, Recorded>, key: string): Response {
	const path = pathOf(key);
	const hit = store.get(key) ?? store.get(path);
	if (hit) return json(clone(hit.body), hit.status);
	for (const [k, v] of store) {
		if (pathOf(k) === path) return json(clone(v.body), v.status);
	}
	const site = siteLists(store, path);
	if (site) return json(clone(site.lists[0].filter((x) => x.domain_id === site.id)));
	const segs = path.split('/');
	const last = segs.at(-1);
	const item = isId(last) ? findItem(store, segs.slice(0, -1).join('/'), last!) : null;
	const like = sameShape(store, path);
	// Another site's list would show that site's records under this one.
	if (like && SITE_LIST.test(path) && Array.isArray(like.body)) return json([]);
	if (like && item && like.body && typeof like.body === 'object' && !Array.isArray(like.body)) {
		return json({ ...(like.body as object), ...clone(item) });
	}
	if (item) return json(clone(item));
	if (like) return json(like.body, like.status);
	console.info('[demo] no recorded data for GET', key);
	return json({ error: 'No sample data for this view in the demo.' }, 404);
}

function newId() {
	return crypto.randomUUID?.() ?? '10000000-1000-4000-8000-100000000000'.replace(/[018]/g, (c) =>
		(Number(c) ^ (Math.random() * 16) >> (Number(c) / 4)).toString(16)
	);
}

function create(store: Map<string, Recorded>, path: string, body: Record<string, unknown>): Response {
	const now = new Date().toISOString();
	const site = siteLists(store, path);
	const lists = collections(store, path).length ? collections(store, path) : (site?.lists ?? []);
	const template = lists.find((l) => l.length)?.[0];
	const item: Record<string, unknown> = {
		...(template ? clone(template) : {}),
		...body,
		...(site ? { domain_id: site.id } : {}),
		id: newId(),
		created_at: now,
		updated_at: now
	};
	for (const k of Object.keys(item)) {
		if (/password|secret|token/i.test(k)) delete item[k];
	}
	for (const list of lists) list.unshift(item);
	return json(item, 201);
}

function update(store: Map<string, Recorded>, path: string, body: Record<string, unknown>): Response {
	const segs = path.split('/');
	const last = segs.at(-1);
	if (isId(last)) {
		const item = findItem(store, segs.slice(0, -1).join('/'), last!);
		if (item) Object.assign(item, body, { updated_at: new Date().toISOString() });
		const detail = store.get(path);
		if (detail && detail.body && typeof detail.body === 'object') Object.assign(detail.body, body);
		return json(clone(item ?? detail?.body ?? body));
	}
	const rec = store.get(path);
	if (rec && rec.body && typeof rec.body === 'object' && !Array.isArray(rec.body)) {
		Object.assign(rec.body, body);
		return json(clone(rec.body));
	}
	return json({ success: true, ...body });
}

function remove(store: Map<string, Recorded>, path: string): Response {
	const segs = path.split('/');
	const last = segs.at(-1);
	if (isId(last)) {
		const parent = segs.slice(0, -1).join('/');
		for (const list of collections(store, parent)) {
			const i = list.findIndex((x) => String(x.id) === last);
			if (i >= 0) list.splice(i, 1);
		}
		for (const k of [...store.keys()]) if (pathOf(k).startsWith(path)) store.delete(k);
	}
	return json(null, 204);
}

function special(method: string, path: string): Response | null {
	// Solo opens the terminal and the code editor in a new tab, served by the
	// server itself, so the demo cannot show them.
	if (method === 'POST' && path === '/terminal/sessions') return notInDemo('The terminal');
	if (path.startsWith('/terminal/codeserver')) return notInDemo('The code editor');
	if (path.startsWith('/webmail')) return notInDemo('Webmail');
	return null;
}

function bodyOf(init?: RequestInit): Record<string, unknown> {
	if (typeof init?.body !== 'string') return {};
	try {
		const v = JSON.parse(init.body);
		return v && typeof v === 'object' && !Array.isArray(v) ? v : {};
	} catch {
		return {};
	}
}

async function handle(method: string, url: URL, init?: RequestInit): Promise<Response> {
	await new Promise((r) => setTimeout(r, 80 + Math.random() * 160));
	const path = url.pathname.slice(API.length);
	const key = path + url.search;
	const body = bodyOf(init);

	if (path === '/auth/login') {
		writeRole('owner');
		await data('owner');
		return json({ access_token: 'demo.owner', requires_totp: false });
	}
	if (path === '/auth/refresh') {
		return role ? json({ access_token: `demo.${role}` }) : json({ error: 'No session' }, 401);
	}
	if (path === '/auth/logout') {
		writeRole(null);
		return json(null, 204);
	}
	if (!role) {
		if (method === 'GET' && PUBLIC.includes(path)) return get(await data('owner'), key);
		return json({ error: 'Not logged in' }, 401);
	}

	const store = await data(role);
	const own = special(method, path);
	if (own) return own;
	if (method === 'GET') return get(store, key);
	if (method === 'DELETE') return remove(store, path);
	if (method === 'PUT' || method === 'PATCH') return update(store, path, body);
	if (method === 'POST') {
		if (collections(store, path).length || siteLists(store, path)) return create(store, path, body);
		return json({
			success: true,
			status: 'ok',
			message: 'Done. In the demo nothing runs on a real server.'
		});
	}
	return json({ success: true });
}

function demoFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
	const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
	const url = new URL(raw, location.href);
	if (url.origin !== location.origin || !url.pathname.startsWith('/api/')) {
		return nativeFetch(input, init);
	}
	const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();
	return handle(method, url, init);
}

// ── Live connections ───────────────────────────────────────────────────

/** The monitoring page's live feed: a fresh copy of the recorded snapshot every few seconds. */
class DemoSocket extends EventTarget {
	static CONNECTING = 0;
	static OPEN = 1;
	static CLOSING = 2;
	static CLOSED = 3;
	readyState = 0;
	binaryType: BinaryType = 'blob';
	url: string;
	onopen: ((e: Event) => void) | null = null;
	onmessage: ((e: MessageEvent) => void) | null = null;
	onclose: ((e: Event) => void) | null = null;
	onerror: ((e: Event) => void) | null = null;
	private timer: ReturnType<typeof setInterval> | null = null;

	constructor(url: string | URL) {
		super();
		this.url = String(url);
		setTimeout(() => {
			if (this.readyState !== 0) return;
			this.readyState = 1;
			this.emit('open');
		}, 150);
	}

	private emit(type: string, data?: unknown) {
		const ev = type === 'message' ? new MessageEvent('message', { data }) : new Event(type);
		this.dispatchEvent(ev);
		const handler = (this as unknown as Record<string, ((e: Event) => void) | null>)[`on${type}`];
		handler?.call(this, ev);
	}

	send() {
		if (!this.url.includes('/monitoring/ws') || this.timer) return;
		this.emit('message', JSON.stringify({ authenticated: true }));
		void this.streamSnapshots();
	}

	private async streamSnapshots() {
		const store = role ? await data(role) : null;
		const base = store?.get('/admin/monitoring/snapshot')?.body as Record<string, unknown> | undefined;
		if (!base) return;
		const tick = () => {
			const snap = clone(base);
			jitter(snap);
			this.emit('message', JSON.stringify(snap));
		};
		tick();
		this.timer = setInterval(tick, 3000);
	}

	close() {
		if (this.timer) clearInterval(this.timer);
		if (this.readyState === 3) return;
		this.readyState = 3;
		this.emit('close');
	}
}

/** Small random movement in the usage numbers of a monitoring snapshot. */
function jitter(o: unknown) {
	if (!o || typeof o !== 'object') return;
	for (const [k, v] of Object.entries(o as Record<string, unknown>)) {
		if (typeof v === 'number' && /pct|percent|usage|kbs|load/i.test(k)) {
			const moved = v * (0.85 + Math.random() * 0.3) + (Math.random() - 0.5);
			(o as Record<string, unknown>)[k] = Math.max(0, Math.round(moved * 10) / 10);
		} else if (v && typeof v === 'object') {
			jitter(v);
		}
	}
}

class DemoEventSource extends EventTarget {
	static CONNECTING = 0;
	static OPEN = 1;
	static CLOSED = 2;
	readyState = 0;
	onopen = null;
	onmessage = null;
	onerror = null;
	constructor(readonly url: string) {
		super();
	}
	close() {
		this.readyState = 2;
	}
}

export async function installDemo() {
	const w = window as unknown as Record<string, unknown>;
	// build-demo.sh puts a one-line shim in index.html that saves the real
	// fetch and forwards to __demoFetch: SvelteKit keeps its own reference to
	// window.fetch from before this module runs.
	nativeFetch = (w.__nativeFetch as typeof fetch) ?? window.fetch.bind(window);
	w.__demoFetch = demoFetch;
	window.fetch = demoFetch as typeof fetch;
	w.WebSocket = DemoSocket;
	w.EventSource = DemoEventSource;
	role = readRole();
	if (role) await data(role);
}
