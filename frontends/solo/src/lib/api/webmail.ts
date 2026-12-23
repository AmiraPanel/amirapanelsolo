/**
 * Amira Webmail REST client — `/api/v1/webmail/*`.
 *
 * Independent of the panel's `api` client: webmail sessions live in the
 * HttpOnly cookie `amira_wm` (Path=/api/v1/webmail, SameSite=Strict), never in
 * JS. Every state-changing request carries `X-Amira-Webmail: 1` (CSRF guard).
 * A 401 sends the user to `/webmail/login?redirect=<current page>`.
 */
import { goto } from '$app/navigation';

export const WEBMAIL_API = '/api/v1/webmail';

// ── Shapes (keep in sync with amira-solo handlers) ───────────────────────────

/** An address as the server returns it; `name` is null when the header had none. */
export interface MailAddress {
	name: string | null;
	address: string;
}

export type SpecialUse = 'inbox' | 'sent' | 'drafts' | 'trash' | 'junk' | 'archive';

export interface WebmailFolder {
	/** Full IMAP path (UTF-8), the folder's identity in every request. */
	path: string;
	/** Last path segment, for display. */
	name: string;
	/** Parent folder path, or null at the top level. */
	parent: string | null;
	delimiter: string | null;
	special_use: SpecialUse | null;
	total: number;
	unread: number;
	subscribed: boolean;
}

export interface MessageFlags {
	seen: boolean;
	flagged: boolean;
	answered: boolean;
	draft: boolean;
}

/** Flags the client may add or remove. */
export type FlagName = 'seen' | 'flagged' | 'answered';

export interface MessageSummary {
	uid: number;
	/**
	 * Folder the message is in. Always sent by the server (search with
	 * in:anywhere returns several folders); the client fills it in for
	 * older servers. UIDs are only unique within one folder.
	 */
	folder: string;
	subject: string | null;
	from: MailAddress | null;
	to: MailAddress[];
	/** RFC 3339. */
	date: string | null;
	size: number;
	flags: MessageFlags;
	has_attachments: boolean;
	/** First ~140 characters of the text. */
	preview: string | null;
}

export type MessageFilter = 'unread' | 'flagged' | 'attachments';
/** `-date` = newest first (default), `date` = oldest first. */
export type MessageSort = 'date' | '-date';

/** One parsed search term (`query.terms` of a search response). */
export interface SearchTerm {
	/** Operator (`from`, `has`, …); null/empty for plain words. */
	op: string | null;
	value: string;
	negated: boolean;
}

export interface MessageListResponse {
	total: number;
	page: number;
	per_page: number;
	messages: MessageSummary[];
	/** Present for searches: how the server read `q`. */
	query?: { terms?: SearchTerm[] } | null;
}

export interface MessageAttachment {
	/** MIME part number, e.g. "2" or "1.2". */
	part: string;
	filename: string | null;
	content_type: string;
	size: number;
	inline: boolean;
	cid?: string | null;
}

export interface MessageAuthResults {
	/** e.g. "pass" | "fail" | "softfail" | "neutral" | "none" */
	spf?: string | null;
	dkim?: string | null;
	dmarc?: string | null;
}

export interface MessageSpamInfo {
	score?: number | null;
	is_spam: boolean;
}

export interface FullMessage {
	uid: number;
	folder: string;
	subject: string | null;
	from: MailAddress | null;
	to: MailAddress[];
	cc: MailAddress[];
	bcc?: MailAddress[] | null;
	reply_to?: MailAddress[] | null;
	date: string | null;
	message_id: string | null;
	in_reply_to: string | null;
	/** Message-IDs (angle brackets included). A space-separated string is tolerated, see `normalizeReferences`. */
	references: string[] | string | null;
	flags: MessageFlags;
	text: string | null;
	/** Sanitized on the server (ammonia); null for text-only mail. */
	html: string | null;
	remote_images_blocked: boolean;
	attachments: MessageAttachment[];
	/** Raw List-Unsubscribe header value, e.g. "<https://…>, <mailto:…>". */
	list_unsubscribe?: string | null;
	spam?: MessageSpamInfo | null;
	auth?: MessageAuthResults | null;
}

export interface WebmailQuota {
	used_bytes: number;
	/** null/0 = unlimited. */
	limit_bytes: number | null;
}

export interface WebmailMe {
	email: string;
	display_name: string | null;
	quota: WebmailQuota | null;
	/**
	 * Panel user (email) who opened this session with one-click webmail;
	 * null for a normal password login. Absent on servers that don't report it.
	 */
	opened_by?: string | null;
}

export interface LoginResponse {
	email: string;
	display_name: string | null;
}

export interface WebmailUpload {
	id: string;
	filename: string;
	size: number;
	content_type: string;
}

export interface ForwardAttachmentRef {
	folder: string;
	uid: number;
	part: string;
}

/** Body of POST /send and POST /drafts. Addresses are `{name, address}` objects. */
export interface ComposePayload {
	to: MailAddress[];
	cc: MailAddress[];
	bcc: MailAddress[];
	subject: string;
	html: string;
	text?: string;
	/** Upload ids from POST /uploads. */
	attachments: string[];
	forward_attachments?: ForwardAttachmentRef[];
	in_reply_to?: string;
	references?: string[];
	reply_to_uid?: number;
	reply_folder?: string;
	draft_uid?: number;
}

export interface Contact {
	/** null for "recent recipient" suggestions that are not saved contacts. */
	id: string | null;
	name: string | null;
	email: string;
	notes: string | null;
}

export interface ContactInput {
	name: string;
	email: string;
	notes?: string;
}

/**
 * `proxy` (default): remote images are rewritten by the server to signed
 * same-origin `/api/v1/webmail/image-proxy?…` URLs and shown. `always` is a
 * legacy alias of `proxy`. `contacts`: proxied for senders in the contacts,
 * blocked for others. `never`: blocked until "Show images".
 */
export type RemoteImagesPolicy = 'never' | 'contacts' | 'proxy' | 'always';

/** `always` is stored by older versions; it means `proxy` now. */
export function normalizeImagePolicy(p: RemoteImagesPolicy | string | null | undefined): Exclude<RemoteImagesPolicy, 'always'> {
	return p === 'never' || p === 'contacts' ? p : 'proxy';
}

/** Path prefix of proxied remote images inside sanitized mail HTML. */
export const IMAGE_PROXY_PATH = '/api/v1/webmail/image-proxy';
export type ReplyQuote = 'top' | 'bottom';
export type WebmailTheme = 'system' | 'light' | 'dark';

export interface WebmailSettings {
	display_name: string;
	signature_html: string;
	page_size: number;
	remote_images: RemoteImagesPolicy;
	reply_quote: ReplyQuote;
	theme: WebmailTheme;
	mark_read_delay_s: number;
}

export const DEFAULT_SETTINGS: WebmailSettings = {
	display_name: '',
	signature_html: '',
	page_size: 50,
	remote_images: 'proxy',
	reply_quote: 'top',
	theme: 'system',
	mark_read_delay_s: 0
};

export interface VacationSettings {
	enabled: boolean;
	subject: string;
	body: string;
	/** YYYY-MM-DD */
	start_date?: string | null;
	end_date?: string | null;
}

// ── Filters (Sieve script managed by the server) ───────────────────────────

/** `to_cc` = To or Cc; `header` = a custom header named by `FilterCondition.header`. */
export type FilterField = 'from' | 'to_cc' | 'subject' | 'header' | 'size';
/**
 * `size` takes only `over` / `under`; every other field the text operators.
 * `matches` = wildcards (`*` any text, `?` one character). For `from` /
 * `to_cc`, `is` / `not_is` compare the bare address; `contains` / `matches`
 * look at the whole header (name + address).
 */
export type FilterOp = 'contains' | 'not_contains' | 'is' | 'not_is' | 'matches' | 'not_matches' | 'over' | 'under';

export interface FilterCondition {
	field: FilterField;
	op: FilterOp;
	/** For `size`: `500K`, `10M`, `2048` (bytes) — /^\d{1,9}[KMG]?$/i. */
	value: string;
	/** Header name, only for field `header` (e.g. `List-Id`). */
	header?: string;
}

/**
 * `move` / `copy`: value = folder path. `forward` ("Redirect to": not kept
 * here unless another action keeps it) / `forward_copy` ("Send a copy to"):
 * value = address. `reject`: value = optional reason. Others take no value.
 */
export type FilterActionType = 'move' | 'copy' | 'mark_read' | 'flag' | 'forward' | 'forward_copy' | 'reject' | 'discard' | 'stop';

export interface FilterAction {
	type: FilterActionType;
	value?: string;
}

export interface MailFilter {
	/** Assigned by the server. */
	id?: string;
	name: string;
	enabled: boolean;
	match: 'all' | 'any';
	/** Empty = every message. */
	conditions: FilterCondition[];
	actions: FilterAction[];
}

/** Rules left by the previous webmail (Roundcube); still applied after the filters when enabled. */
export interface LegacyFilters {
	name: string;
	enabled: boolean;
	script: string;
}

export interface FilterLimits {
	max_filters: number;
	max_conditions: number;
	max_actions: number;
	/** forward + forward_copy actions across all enabled filters (mail server limit). */
	max_forwards: number;
	max_value_chars: number;
}

export interface FiltersResponse {
	filters: MailFilter[];
	legacy: LegacyFilters | null;
	limits: FilterLimits;
}

// ── Contacts import / export ────────────────────────────────────────────────

export interface ImportEntry {
	name: string;
	email: string;
	notes: string;
	/** A saved contact with this email already exists. */
	existing: { id: string; name: string; notes: string } | null;
}

export interface ImportParseResponse {
	format: 'vcard' | 'csv';
	entries: ImportEntry[];
	/** `entry` is 1-based in the file. */
	skipped: { entry: number; reason: string }[];
	total: number;
}

/** skip = keep mine; merge = fill in blanks and add notes; overwrite = replace with the imported one. */
export type ImportDuplicates = 'skip' | 'merge' | 'overwrite';

export interface ImportResult {
	created: number;
	updated: number;
	skipped: number;
	errors: { email: string; error: string }[];
}

/** Text the server accepts for one import (bytes, after decoding). */
export const CONTACTS_IMPORT_MAX_BYTES = 2 * 1024 * 1024;
export const CONTACTS_IMPORT_MAX_ENTRIES = 5000;

/** One webmail session of the mailbox (GET /auth/sessions). */
export interface WebmailSession {
	id: string;
	/** RFC 3339. */
	created_at: string;
	last_active_at: string;
	ip: string | null;
	user_agent: string | null;
	/** The session making this request. */
	current: boolean;
	/** Panel user who opened it with one-click webmail (null: password login). */
	opened_by?: string | null;
}

export interface SendResponse {
	sent: boolean;
	/** Sent, but the copy could not be stored in Sent (usually a full mailbox). */
	sent_copy_failed?: boolean;
	/** `over_quota` | `sent_copy_failed`, with `warning` as text. */
	warning_code?: string;
	warning?: string;
}

/** SSE `/events` payload. */
export interface MailboxEvent {
	type: 'mailbox';
	folder: string;
	unread: number;
}

// ── Errors ──────────────────────────────────────────────────────────────────

export class WebmailApiError extends Error {
	constructor(
		message: string,
		readonly status: number,
		readonly code?: string,
		/** Seconds, from a 429's `Retry-After` header or `retry_after` field. */
		readonly retryAfter?: number
	) {
		super(message);
		this.name = 'WebmailApiError';
	}
}

export const OVER_QUOTA_MESSAGE = 'Your mailbox is full. Delete some messages or empty the Trash, then try again.';

export function errorMessage(err: unknown, fallback = 'Something went wrong'): string {
	if (err instanceof WebmailApiError && err.code === 'over_quota') return OVER_QUOTA_MESSAGE;
	if (err instanceof Error && err.message) return err.message;
	return fallback;
}

/** "45 seconds" / "1 minute" / "15 minutes". */
export function formatRetry(seconds: number): string {
	const s = Math.max(1, Math.ceil(seconds));
	if (s < 60) return `${s} second${s === 1 ? '' : 's'}`;
	const m = Math.ceil(s / 60);
	return `${m} minute${m === 1 ? '' : 's'}`;
}

// ── Transport ───────────────────────────────────────────────────────────────

let redirecting = false;

/** Send the browser to the webmail login, remembering where it was. */
export function redirectToWebmailLogin() {
	if (typeof window === 'undefined' || redirecting) return;
	const here = window.location.pathname + window.location.search;
	if (window.location.pathname.startsWith('/webmail/login')) return;
	redirecting = true;
	const target = here.startsWith('/webmail') && here !== '/webmail' ? `?redirect=${encodeURIComponent(here)}` : '';
	goto(`/webmail/login${target}`, { replaceState: true }).finally(() => {
		redirecting = false;
	});
}

type Query = Record<string, string | number | boolean | null | undefined>;

function qs(query?: Query): string {
	if (!query) return '';
	const p = new URLSearchParams();
	for (const [k, v] of Object.entries(query)) {
		if (v === undefined || v === null || v === '') continue;
		p.set(k, typeof v === 'boolean' ? (v ? '1' : '0') : String(v));
	}
	const s = p.toString();
	return s ? `?${s}` : '';
}

interface RequestOptions {
	body?: unknown;
	query?: Query;
	/** Don't redirect to the login page on 401 (login page probes, logout). */
	noAuthRedirect?: boolean;
	signal?: AbortSignal;
}

async function parseError(res: Response): Promise<WebmailApiError> {
	let message = `${res.status} ${res.statusText || 'Request failed'}`;
	let code: string | undefined;
	let retryAfter: number | undefined;
	try {
		const data = await res.json();
		if (data && typeof data === 'object') {
			if (typeof data.error === 'string' && data.error) message = data.error;
			if (typeof data.code === 'string') code = data.code;
			if (typeof data.retry_after === 'number') retryAfter = data.retry_after;
		}
	} catch {
		// non-JSON error body
	}
	const header = Number(res.headers.get('Retry-After'));
	if (retryAfter === undefined && Number.isFinite(header) && header > 0) retryAfter = header;
	if (res.status === 413 && !code) message = 'The file or message is too large for this server.';
	return new WebmailApiError(message, res.status, code, retryAfter);
}

/** One webmail API call: the session cookie and CSRF header, a 401 sends
 * the page to the login, any other failure throws a WebmailApiError (status
 * 0: network). */
export async function webmailRequest<T>(method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', path: string, opts: RequestOptions = {}): Promise<T> {
	return request<T>(method, path, opts);
}

async function request<T>(method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', path: string, opts: RequestOptions = {}): Promise<T> {
	const headers: Record<string, string> = { Accept: 'application/json' };
	if (method !== 'GET') headers['X-Amira-Webmail'] = '1';
	let body: BodyInit | undefined;
	if (opts.body !== undefined) {
		headers['Content-Type'] = 'application/json';
		body = JSON.stringify(opts.body);
	}
	let res: Response;
	try {
		res = await fetch(`${WEBMAIL_API}${path}${qs(opts.query)}`, {
			method,
			headers,
			body,
			credentials: 'include',
			signal: opts.signal
		});
	} catch (err) {
		if (err instanceof DOMException && err.name === 'AbortError') throw err;
		throw new WebmailApiError('Cannot reach the mail server. Check your connection.', 0, 'network');
	}
	if (res.status === 401) {
		const err = await parseError(res);
		if (!opts.noAuthRedirect) redirectToWebmailLogin();
		throw err;
	}
	if (!res.ok) throw await parseError(res);
	if (res.status === 204) return undefined as T;
	const text = await res.text();
	return (text ? JSON.parse(text) : undefined) as T;
}

function enc(v: string | number): string {
	return encodeURIComponent(String(v));
}

// ── URL builders (downloads, inline images, SSE) ────────────────────────────

export function attachmentUrl(folder: string, uid: number, part: string, inline = false): string {
	return `${WEBMAIL_API}/messages/${enc(uid)}/attachments/${enc(part)}${qs({ folder, inline: inline ? 1 : 0 })}`;
}

export function rawMessageUrl(folder: string, uid: number): string {
	return `${WEBMAIL_API}/messages/${enc(uid)}/raw${qs({ folder })}`;
}

export const EVENTS_URL = `${WEBMAIL_API}/events`;

/** vCard 3.0 download of every saved contact (GET, cookie auth). */
export const CONTACTS_EXPORT_URL = `${WEBMAIL_API}/contacts/export`;

// ── Upload with progress (XHR: fetch has no upload progress) ───────────────

export function uploadAttachment(
	file: File,
	onProgress?: (fraction: number) => void,
	signal?: AbortSignal
): Promise<WebmailUpload> {
	return new Promise((resolve, reject) => {
		const xhr = new XMLHttpRequest();
		xhr.open('POST', `${WEBMAIL_API}/uploads`);
		xhr.withCredentials = true;
		xhr.setRequestHeader('X-Amira-Webmail', '1');
		xhr.setRequestHeader('Accept', 'application/json');
		xhr.responseType = 'text';
		xhr.upload.onprogress = (e) => {
			if (e.lengthComputable && onProgress) onProgress(e.loaded / e.total);
		};
		xhr.onload = () => {
			let data: any = null;
			try {
				data = xhr.responseText ? JSON.parse(xhr.responseText) : null;
			} catch {
				data = null;
			}
			if (xhr.status === 401) {
				redirectToWebmailLogin();
				reject(new WebmailApiError(data?.error ?? 'Session expired', 401, data?.code));
				return;
			}
			if (xhr.status < 200 || xhr.status >= 300) {
				const msg =
					xhr.status === 413
						? `${file.name} is too large for this server.`
						: data?.code === 'over_quota' || xhr.status === 507
							? OVER_QUOTA_MESSAGE
							: (data?.error ?? `Upload failed (${xhr.status})`);
				reject(new WebmailApiError(msg, xhr.status, data?.code));
				return;
			}
			resolve(data as WebmailUpload);
		};
		xhr.onerror = () => reject(new WebmailApiError('Upload failed: network error', 0, 'network'));
		xhr.onabort = () => reject(new DOMException('Upload cancelled', 'AbortError'));
		signal?.addEventListener('abort', () => xhr.abort(), { once: true });
		const form = new FormData();
		form.append('file', file, file.name);
		xhr.send(form);
	});
}

// ── Endpoints ───────────────────────────────────────────────────────────────

export const webmailApi = {
	// auth
	login: (email: string, password: string) =>
		request<LoginResponse>('POST', '/auth/login', { body: { email, password }, noAuthRedirect: true }),
	/** One-click login from the panel: trades the single-use token for a session cookie (401 `sso_invalid`). */
	sso: (token: string) => request<LoginResponse>('POST', '/auth/sso', { body: { token }, noAuthRedirect: true }),
	logout: () => request<void>('POST', '/auth/logout', { noAuthRedirect: true }),
	logoutAll: () => request<void>('POST', '/auth/logout-all', { noAuthRedirect: true }),
	me: (opts: { noAuthRedirect?: boolean } = {}) => request<WebmailMe>('GET', '/auth/me', opts),
	changePassword: (current_password: string, new_password: string) =>
		request<void>('POST', '/auth/password', { body: { current_password, new_password } }),
	sessions: () => request<WebmailSession[]>('GET', '/auth/sessions'),
	/** 204; 403/409 for the current session (use logout instead). */
	endSession: (id: string) => request<void>('DELETE', `/auth/sessions/${enc(id)}`),

	// folders
	folders: () => request<WebmailFolder[]>('GET', '/folders'),
	createFolder: (name: string, parent?: string | null) =>
		request<WebmailFolder>('POST', '/folders', { body: parent ? { name, parent } : { name } }),
	renameFolder: (path: string, new_name: string) =>
		request<WebmailFolder>('PATCH', '/folders', { body: { path, new_name } }),
	/** 409 when the folder still has sub-folders. */
	deleteFolder: (path: string) => request<void>('DELETE', '/folders', { query: { path } }),
	/** Trash / Junk only (else 422 `invalid`): deletes every message for good. */
	emptyFolder: (path: string) => request<void>('POST', '/folders/empty', { body: { path } }),
	markFolderRead: (path: string) => request<void>('POST', '/folders/mark-read', { body: { path } }),

	// messages
	listMessages: (
		params: { folder: string; page?: number; per_page?: number; q?: string; filter?: MessageFilter | ''; sort?: MessageSort },
		signal?: AbortSignal
	) => request<MessageListResponse>('GET', '/messages', { query: { ...params }, signal }),
	/**
	 * `peek=1`: don't set \Seen (the client marks it read after the user's
	 * mark-read delay). `allow_remote=1`: keep remote images for this one view.
	 */
	getMessage: (folder: string, uid: number, opts: { peek?: boolean; allowRemote?: boolean } = {}, signal?: AbortSignal) =>
		request<FullMessage>('GET', `/messages/${enc(uid)}`, {
			query: { folder, peek: opts.peek || undefined, allow_remote: opts.allowRemote || undefined },
			signal
		}),
	setFlags: (folder: string, uids: number[], add: FlagName[] = [], remove: FlagName[] = []) =>
		request<void>('POST', '/messages/flags', { body: { folder, uids, add, remove } }),
	move: (folder: string, uids: number[], to: string) =>
		request<void>('POST', '/messages/move', { body: { folder, uids, to } }),
	delete: (folder: string, uids: number[]) => request<void>('POST', '/messages/delete', { body: { folder, uids } }),
	spam: (folder: string, uids: number[], spam: boolean) =>
		request<void>('POST', '/messages/spam', { body: { folder, uids, spam } }),

	// compose
	upload: uploadAttachment,
	deleteUpload: (id: string) => request<void>('DELETE', `/uploads/${enc(id)}`),
	saveDraft: (body: ComposePayload) => request<{ uid: number }>('POST', '/drafts', { body }),
	send: (body: ComposePayload) => request<SendResponse>('POST', '/send', { body }),

	// contacts
	contacts: (q?: string, signal?: AbortSignal) => request<Contact[]>('GET', '/contacts', { query: { q }, signal }),
	createContact: (c: ContactInput) => request<Contact>('POST', '/contacts', { body: c }),
	updateContact: (id: string, c: ContactInput) => request<Contact>('PUT', `/contacts/${enc(id)}`, { body: c }),
	deleteContact: (id: string) => request<void>('DELETE', `/contacts/${enc(id)}`),
	/** Parse a .vcf / .csv file (text ≤ 2 MB) into a preview; nothing is saved. */
	parseContactsImport: (data: string, filename?: string) =>
		request<ImportParseResponse>('POST', '/contacts/import/parse', { body: filename ? { data, filename } : { data } }),
	importContacts: (contacts: ContactInput[], duplicates: ImportDuplicates) =>
		request<ImportResult>('POST', '/contacts/import', { body: { contacts, duplicates } }),

	// settings
	getSettings: () => request<WebmailSettings>('GET', '/settings'),
	updateSettings: (s: WebmailSettings) => request<WebmailSettings>('PUT', '/settings', { body: s }),
	getVacation: () => request<VacationSettings>('GET', '/vacation'),
	updateVacation: (v: VacationSettings) => request<VacationSettings>('PUT', '/vacation', { body: v }),
	getFilters: () => request<FiltersResponse>('GET', '/filters'),
	/** The whole ordered list (order = execution order); the server assigns ids. */
	updateFilters: (filters: MailFilter[]) => request<FiltersResponse>('PUT', '/filters', { body: { filters } }),
	setLegacyFilters: (enabled: boolean) => request<FiltersResponse>('PUT', '/filters/legacy', { body: { enabled } })
};

/** `references` as an array whatever form the server used. */
export function normalizeReferences(r: FullMessage['references']): string[] {
	if (!r) return [];
	if (Array.isArray(r)) return r.filter(Boolean);
	return r.split(/\s+/).filter(Boolean);
}
