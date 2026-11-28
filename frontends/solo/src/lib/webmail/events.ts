/**
 * Live mailbox updates over SSE (`GET /api/v1/webmail/events`), reconnecting
 * with exponential backoff. EventSource cannot see HTTP status codes, so after
 * a failure we ask `/auth/me` whether the session is still valid: a 401 there
 * sends the user to the login page instead of retrying forever.
 */
import { EVENTS_URL, webmailApi, WebmailApiError, type MailboxEvent } from '$lib/api/webmail';

export type LiveStatus = 'connecting' | 'live' | 'offline';

export function connectMailboxEvents(
	onEvent: (e: MailboxEvent) => void,
	onStatus?: (s: LiveStatus) => void
): () => void {
	let es: EventSource | null = null;
	let stopped = false;
	let attempt = 0;
	let timer: ReturnType<typeof setTimeout> | null = null;

	const open = () => {
		if (stopped) return;
		onStatus?.('connecting');
		es = new EventSource(EVENTS_URL, { withCredentials: true });
		es.onopen = () => {
			attempt = 0;
			onStatus?.('live');
		};
		const handle = (msg: MessageEvent) => {
			if (typeof msg.data !== 'string' || !msg.data || msg.data === 'ping') return;
			try {
				const data = JSON.parse(msg.data);
				if (data && data.type === 'mailbox' && typeof data.folder === 'string') onEvent(data as MailboxEvent);
			} catch {
				// keep-alive or unknown payload
			}
		};
		es.onmessage = handle;
		// Tolerate a server that names its events (`event: mailbox`).
		es.addEventListener('mailbox', handle as EventListener);
		es.onerror = () => {
			es?.close();
			es = null;
			if (stopped) return;
			onStatus?.('offline');
			scheduleReconnect();
		};
	};

	const scheduleReconnect = () => {
		attempt++;
		const delay = Math.min(60_000, 1000 * 2 ** Math.min(attempt, 6)) * (0.75 + Math.random() * 0.5);
		timer = setTimeout(async () => {
			timer = null;
			if (stopped) return;
			try {
				// Throws (and redirects to login) on 401.
				await webmailApi.me();
			} catch (err) {
				if (err instanceof WebmailApiError && err.status === 401) return;
			}
			open();
		}, delay);
	};

	const onVisible = () => {
		// Coming back to the tab: reconnect at once instead of waiting out the backoff.
		if (document.visibilityState === 'visible' && !es && !stopped) {
			if (timer) clearTimeout(timer);
			timer = null;
			attempt = 0;
			open();
		}
	};
	document.addEventListener('visibilitychange', onVisible);

	open();

	return () => {
		stopped = true;
		if (timer) clearTimeout(timer);
		es?.close();
		es = null;
		document.removeEventListener('visibilitychange', onVisible);
	};
}
