/**
 * Gmail-style search syntax for Amira Webmail. The server parses `q`
 * (GET /messages); these helpers only tokenize it for display (chips), build
 * it from the advanced-search form, and read the form back from a query.
 * Operators (keep in sync with the backend): from: to: cc: bcc: subject:
 * "exact phrase", words, has:attachment, has:star, is:starred, is:unread,
 * is:read, is:answered, is:draft, before:/after:/on: (YYYY-MM-DD),
 * older_than:/newer_than: (Nd/Nw/Nm/Ny), larger:/smaller: (N, Nk, Nm),
 * filename:, in:<folder>, in:anywhere, leading - for negation, OR.
 */
import type { SearchTerm, WebmailFolder } from '$lib/api/webmail';
import { folderLabel } from './utils';

export const SEARCH_OPERATORS = [
	'from',
	'to',
	'cc',
	'bcc',
	'subject',
	'has',
	'is',
	'before',
	'after',
	'on',
	'older_than',
	'newer_than',
	'larger',
	'smaller',
	'filename',
	'in'
] as const;

const KNOWN = new Set<string>(SEARCH_OPERATORS);

export const OPERATOR_VALUES: Record<string, string[]> = {
	is: ['unread', 'read', 'starred', 'answered', 'draft'],
	has: ['attachment', 'star']
};

export interface SearchToken {
	/** Exact source text, including the minus and quotes. */
	raw: string;
	/** Lower-case operator, or null for words / phrases. */
	op: string | null;
	value: string;
	negated: boolean;
	quoted: boolean;
	/** The bare word OR between two terms. */
	or: boolean;
}

/** Split a query into terms the way the server reads it (quotes respected). */
export function tokenizeQuery(q: string): SearchToken[] {
	const out: SearchToken[] = [];
	let i = 0;
	while (i < q.length) {
		while (i < q.length && /\s/.test(q[i]!)) i++;
		if (i >= q.length) break;
		const start = i;
		let negated = false;
		if (q[i] === '-' && i + 1 < q.length && !/\s/.test(q[i + 1]!)) {
			negated = true;
			i++;
		}
		let op: string | null = null;
		const m = /^([a-z_]+):/i.exec(q.slice(i));
		if (m && KNOWN.has(m[1]!.toLowerCase())) {
			op = m[1]!.toLowerCase();
			i += m[0].length;
		}
		let value: string;
		let quoted = false;
		if (q[i] === '"') {
			quoted = true;
			const end = q.indexOf('"', i + 1);
			value = end < 0 ? q.slice(i + 1) : q.slice(i + 1, end);
			i = end < 0 ? q.length : end + 1;
		} else {
			const w = /^\S*/.exec(q.slice(i))![0];
			value = w;
			i += w.length;
		}
		const raw = q.slice(start, i);
		const or = !op && !negated && !quoted && value === 'OR';
		out.push({ raw, op, value, negated, quoted, or });
	}
	return out;
}

function quoteIfNeeded(v: string, force = false): string {
	return force || /\s/.test(v) || v === '' ? `"${v.replace(/"/g, '')}"` : v;
}

export function serializeToken(t: Pick<SearchToken, 'op' | 'value' | 'negated'> & { quoted?: boolean }): string {
	const value = quoteIfNeeded(t.value, !t.op && !!t.quoted);
	return `${t.negated ? '-' : ''}${t.op ? `${t.op}:` : ''}${value}`;
}

/** Tokens from the server's parsed terms (when the response carries them). */
export function tokensFromTerms(terms: SearchTerm[]): SearchToken[] {
	return terms.map((t) => {
		const op = t.op && t.op !== 'text' && t.op !== 'word' && t.op !== 'phrase' ? t.op.toLowerCase() : null;
		const quoted = t.op === 'phrase' || (!op && /\s/.test(t.value));
		const tok = { op, value: t.value, negated: !!t.negated, quoted };
		return { ...tok, raw: serializeToken(tok), or: false };
	});
}

/** The query without one token (for removable chips). */
export function removeToken(tokens: SearchToken[], index: number): string {
	const rest = tokens.filter((_, i) => i !== index);
	// Drop an OR left dangling at either end or doubled.
	const cleaned = rest.filter((t, i) => !t.or || (i > 0 && i < rest.length - 1 && !rest[i - 1]!.or));
	return cleaned.map((t) => t.raw).join(' ');
}

/** The query with any in: term replaced (or removed with `null`). */
export function withScope(q: string, scope: string | null): string {
	const kept = tokenizeQuery(q)
		.filter((t) => t.op !== 'in')
		.map((t) => t.raw);
	if (scope) kept.push(`in:${quoteIfNeeded(scope)}`);
	return kept.join(' ');
}

/** The scope a query searches: a folder path, 'anywhere', or null (the current folder). */
export function queryScope(q: string): string | null {
	const t = tokenizeQuery(q).find((x) => x.op === 'in' && !x.negated);
	if (!t) return null;
	return t.value.toLowerCase() === 'anywhere' ? 'anywhere' : t.value;
}

export function scopeLabel(scope: string | null, current: WebmailFolder | undefined, folders: WebmailFolder[]): string {
	if (scope === 'anywhere') return 'All mail';
	if (scope) {
		const f = folders.find((x) => x.path === scope) ?? folders.find((x) => x.path.toLowerCase() === scope.toLowerCase());
		return f ? folderLabel(f) : scope;
	}
	return current ? folderLabel(current) : 'this folder';
}

export function chipLabel(t: SearchToken): string {
	const v = t.quoted && !t.op ? `“${t.value}”` : t.value;
	return `${t.negated ? 'not ' : ''}${t.op ? `${t.op}:` : ''}${v}`;
}

// ── Advanced search form ────────────────────────────────────────────────────

export const WITHIN: { value: string; label: string; days: number }[] = [
	{ value: '1d', label: '1 day', days: 1 },
	{ value: '3d', label: '3 days', days: 3 },
	{ value: '1w', label: '1 week', days: 7 },
	{ value: '2w', label: '2 weeks', days: 14 },
	{ value: '1m', label: '1 month', days: 30 },
	{ value: '2m', label: '2 months', days: 60 },
	{ value: '6m', label: '6 months', days: 182 },
	{ value: '1y', label: '1 year', days: 365 }
];

export const ANYWHERE = '__anywhere';

export interface AdvancedSearch {
	from: string;
	to: string;
	subject: string;
	/** Words / "phrases" that must appear. */
	words: string;
	/** Words that must not appear. */
	notWords: string;
	sizeOp: 'larger' | 'smaller';
	/** Number as typed; empty = no size condition. */
	size: string;
	sizeUnit: 'm' | 'k';
	/** One of WITHIN values, or '' for no date condition. */
	within: string;
	/** YYYY-MM-DD centre of the date window. */
	date: string;
	/** Folder path, ANYWHERE, or '' for the current folder. */
	folder: string;
	hasAttachment: boolean;
	unread: boolean;
	starred: boolean;
	/** Terms the form cannot show (cc:, is:read, filename:, OR …), kept as typed. */
	extra: string;
}

export function todayIso(): string {
	const d = new Date();
	return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

function shiftDate(iso: string, days: number): string {
	const [y, m, d] = iso.split('-').map(Number) as [number, number, number];
	const t = new Date(Date.UTC(y, m - 1, d) + days * 864e5);
	return t.toISOString().slice(0, 10);
}

function daysBetween(a: string, b: string): number {
	const p = (s: string) => {
		const [y, m, d] = s.split('-').map(Number) as [number, number, number];
		return Date.UTC(y, m - 1, d);
	};
	return Math.round((p(b) - p(a)) / 864e5);
}

export function emptyAdvanced(): AdvancedSearch {
	return {
		from: '',
		to: '',
		subject: '',
		words: '',
		notWords: '',
		sizeOp: 'larger',
		size: '',
		sizeUnit: 'm',
		within: '',
		date: todayIso(),
		folder: '',
		hasAttachment: false,
		unread: false,
		starred: false,
		extra: ''
	};
}

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

/** The operator string for the form; the current folder needs no in: term. */
export function buildQuery(f: AdvancedSearch, currentFolder: string): string {
	const parts: string[] = [];
	if (f.from.trim()) parts.push(`from:${quoteIfNeeded(f.from.trim())}`);
	if (f.to.trim()) parts.push(`to:${quoteIfNeeded(f.to.trim())}`);
	if (f.subject.trim()) parts.push(`subject:${quoteIfNeeded(f.subject.trim())}`);
	if (f.words.trim()) parts.push(f.words.trim());
	for (const t of tokenizeQuery(f.notWords)) {
		if (t.or) continue;
		parts.push(serializeToken({ ...t, negated: true }));
	}
	// A number input may hand back a number (or null) rather than text.
	const sizeText = String(f.size ?? '').trim();
	const n = Number(sizeText);
	if (sizeText && Number.isFinite(n) && n > 0) parts.push(`${f.sizeOp}:${n}${f.sizeUnit}`);
	const w = WITHIN.find((x) => x.value === f.within);
	if (w && ISO_DATE.test(f.date)) {
		parts.push(`after:${shiftDate(f.date, -w.days)}`, `before:${shiftDate(f.date, w.days)}`);
	}
	if (f.hasAttachment) parts.push('has:attachment');
	if (f.unread) parts.push('is:unread');
	if (f.starred) parts.push('is:starred');
	if (f.folder === ANYWHERE) parts.push('in:anywhere');
	else if (f.folder && f.folder !== currentFolder) parts.push(`in:${quoteIfNeeded(f.folder)}`);
	if (f.extra.trim()) parts.push(f.extra.trim());
	return parts.join(' ');
}

/** Read the form back from a query (anything it cannot show goes to `extra`). */
export function parseAdvanced(q: string, currentFolder: string): AdvancedSearch {
	const f = emptyAdvanced();
	f.folder = currentFolder;
	const words: string[] = [];
	const notWords: string[] = [];
	const extra: string[] = [];
	let after: string | null = null;
	let before: string | null = null;
	const tokens = tokenizeQuery(q);
	// A query with OR cannot be split into fields safely: keep it whole.
	if (tokens.some((t) => t.or)) {
		f.extra = q.trim();
		return f;
	}
	for (const t of tokens) {
		const v = t.value;
		const lv = v.toLowerCase();
		if (!t.op) {
			(t.negated ? notWords : words).push(t.quoted || /\s/.test(v) ? `"${v}"` : v);
			continue;
		}
		if (t.negated) {
			extra.push(t.raw);
			continue;
		}
		if (t.op === 'from' && !f.from) f.from = v;
		else if (t.op === 'to' && !f.to) f.to = v;
		else if (t.op === 'subject' && !f.subject) f.subject = v;
		else if (t.op === 'has' && lv === 'attachment') f.hasAttachment = true;
		else if (t.op === 'is' && lv === 'unread') f.unread = true;
		else if ((t.op === 'is' && lv === 'starred') || (t.op === 'has' && lv === 'star')) f.starred = true;
		else if ((t.op === 'larger' || t.op === 'smaller') && /^\d+(\.\d+)?[km]?$/i.test(v) && !f.size) {
			f.sizeOp = t.op;
			const unit = lv.endsWith('k') ? 'k' : 'm';
			f.sizeUnit = unit;
			f.size = lv.replace(/[km]$/, '');
			// A bare number is bytes: show it in KB.
			if (!/[km]$/i.test(v)) {
				f.size = String(Math.max(1, Math.round(Number(v) / 1024)));
				f.sizeUnit = 'k';
			}
		} else if (t.op === 'after' && ISO_DATE.test(v) && !after) after = v;
		else if (t.op === 'before' && ISO_DATE.test(v) && !before) before = v;
		else if (t.op === 'in') f.folder = lv === 'anywhere' ? ANYWHERE : v;
		else extra.push(t.raw);
	}
	if (after && before) {
		const half = daysBetween(after, before) / 2;
		const w = WITHIN.find((x) => x.days === half);
		if (w) {
			f.within = w.value;
			f.date = shiftDate(after, half);
		} else {
			extra.push(`after:${after}`, `before:${before}`);
		}
	} else {
		if (after) extra.push(`after:${after}`);
		if (before) extra.push(`before:${before}`);
	}
	f.words = words.join(' ');
	f.notWords = notWords.join(' ');
	f.extra = extra.join(' ');
	return f;
}

// ── Tips ────────────────────────────────────────────────────────────────────

export const SEARCH_TIPS: { example: string; meaning: string }[] = [
	{ example: 'from:alice', meaning: 'Sent by someone (name or address)' },
	{ example: 'to:bob@example.com', meaning: 'Sent to someone (also cc: and bcc:)' },
	{ example: 'subject:invoice', meaning: 'Words in the subject' },
	{ example: '"exact phrase"', meaning: 'These words, in this order' },
	{ example: 'has:attachment', meaning: 'Messages with attachments' },
	{ example: 'filename:pdf', meaning: 'Attachment name or type' },
	{ example: 'is:unread  is:read', meaning: 'Unread or read messages' },
	{ example: 'is:starred', meaning: 'Starred messages' },
	{ example: 'is:answered  is:draft', meaning: 'Replied to, or drafts' },
	{ example: 'after:2026-01-01 before:2026-02-01', meaning: 'Date range (also on:)' },
	{ example: 'older_than:1y  newer_than:2w', meaning: 'Age in days, weeks, months or years (d w m y)' },
	{ example: 'larger:5m  smaller:200k', meaning: 'Message size' },
	{ example: 'in:Sent  in:anywhere', meaning: 'A folder, or all folders except Trash and Junk' },
	{ example: '-from:newsletter', meaning: 'Leave out matches (minus sign)' },
	{ example: 'from:alice OR from:bob', meaning: 'Either term' }
];
