// Analytics → Live: the access-log stream (the owner). The server tails the logs
// only while someone watches and keeps nothing; addresses arrive masked and
// are revealed one at a time (audited).
import { api } from './client';

/** A country (ISO alpha-2 code and English name). */
export interface GeoCountry {
	code: string;
	name: string;
}

export interface LiveEvent {
	id: number;
	/** Unix ms (the log has whole seconds). */
	ts: number;
	site: string;
	domain_id: string;
	/** "203.0.x.x" */
	ip_masked: string;
	/** Short random key per visitor (address + browser), for counting only. */
	visitor: string;
	country: GeoCountry | null;
	city: string | null;
	method: string;
	path: string;
	status: number;
	rt_ms: number | null;
	bytes: number;
	bot: boolean;
	bot_name: string | null;
	browser: string | null;
	os: string | null;
	device: string | null;
	/** A person's page view. */
	page: boolean;
	/** "reading /ຂ່າວສານ/", "logging in to WordPress", … */
	action: string;
}

export interface LiveHello {
	server: GeoCountry | null;
	window_minutes: number;
	geoip_available: boolean;
	geoip_attribution: string;
	geoip_attribution_url: string;
	events: LiveEvent[];
	truncated: boolean;
}

export interface LiveStats {
	rps: number;
	sites: Record<string, number>;
	dropped: number;
	sites_watched: number;
}

export interface LiveHandlers {
	onHello: (h: LiveHello) => void;
	onEvents: (events: LiveEvent[]) => void;
	onStats: (s: LiveStats) => void;
	/** `connected` false while reconnecting; `error` explains why. */
	onStatus: (connected: boolean, error?: string) => void;
}

/** Parse one SSE frame ("event: x\ndata: …"). */
function parseFrame(frame: string): { event: string; data: string } | null {
	let event = 'message';
	const data: string[] = [];
	for (const line of frame.split('\n')) {
		if (line.startsWith('event:')) event = line.slice(6).trim();
		else if (line.startsWith('data:')) data.push(line.slice(5).replace(/^ /, ''));
	}
	if (!data.length) return null;
	return { event, data: data.join('\n') };
}

/** Connect to the live stream; reconnects with back-off until `close()`. */
export function connectLive(h: LiveHandlers): { close: () => void } {
	let closed = false;
	let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
	let retry = 1000;
	let timer: ReturnType<typeof setTimeout> | null = null;

	async function run() {
		if (closed) return;
		try {
			const resp = await api.fetchAuthenticated('GET', '/admin/analytics/live/stream');
			if (!resp.ok || !resp.body) {
				const err = await resp.json().catch(() => ({ error: `HTTP ${resp.status}` }));
				throw new Error(err.error ?? `HTTP ${resp.status}`);
			}
			reader = resp.body.getReader();
			const decoder = new TextDecoder();
			let buf = '';
			h.onStatus(true);
			retry = 1000;
			while (!closed) {
				const { done, value } = await reader.read();
				if (done) break;
				buf += decoder.decode(value, { stream: true }).replace(/\r\n/g, '\n');
				let idx: number;
				while ((idx = buf.indexOf('\n\n')) >= 0) {
					const frame = parseFrame(buf.slice(0, idx));
					buf = buf.slice(idx + 2);
					if (!frame || frame.data === 'ping') continue;
					try {
						const json = JSON.parse(frame.data);
						if (frame.event === 'hello') h.onHello(json as LiveHello);
						else if (frame.event === 'events') h.onEvents(json as LiveEvent[]);
						else if (frame.event === 'stats') h.onStats(json as LiveStats);
					} catch {
						// a broken frame: skip it
					}
				}
			}
			if (!closed) h.onStatus(false, 'The connection closed. Reconnecting…');
		} catch (err) {
			if (closed) return;
			h.onStatus(false, err instanceof Error ? err.message : 'Connection lost');
		}
		if (!closed) {
			timer = setTimeout(run, retry);
			retry = Math.min(retry * 2, 30000);
		}
	}

	run();
	return {
		close() {
			closed = true;
			if (timer) clearTimeout(timer);
			reader?.cancel().catch(() => {});
		}
	};
}

export const analyticsLiveApi = {
	/** Everything still held (the last 15 minutes), for the replay. */
	recent: () => api.get<{ events: LiveEvent[]; truncated: boolean }>('/admin/analytics/live/recent'),

	/** The full address of a request (written to the audit log). */
	reveal: (id: number) => api.post<{ id: number; ip: string }>('/admin/analytics/live/reveal', { id })
};
