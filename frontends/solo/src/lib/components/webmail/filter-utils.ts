/**
 * Mail filters: human labels, one-line summaries and client-side validation
 * that mirrors the server's (the server stays authoritative — its 400
 * message is always shown).
 */
import type { FilterAction, FilterActionType, FilterCondition, FilterField, FilterLimits, FilterOp, MailFilter } from '$lib/api/webmail';
import { isValidEmail, sameAddress } from '$lib/webmail/utils';

export const FIELDS: { value: FilterField; label: string }[] = [
	{ value: 'from', label: 'From' },
	{ value: 'to_cc', label: 'To or Cc' },
	{ value: 'subject', label: 'Subject' },
	{ value: 'header', label: 'Header…' },
	{ value: 'size', label: 'Size' }
];

export const OP_LABELS: Record<FilterOp, string> = {
	contains: 'contains',
	not_contains: 'does not contain',
	is: 'is',
	not_is: 'is not',
	matches: 'matches (wildcards)',
	not_matches: 'does not match',
	over: 'larger than',
	under: 'smaller than'
};

const TEXT_OPS: FilterOp[] = ['contains', 'not_contains', 'is', 'not_is', 'matches', 'not_matches'];
const SIZE_OPS: FilterOp[] = ['over', 'under'];

export function opsFor(field: FilterField): FilterOp[] {
	return field === 'size' ? SIZE_OPS : TEXT_OPS;
}

export const ACTIONS: { value: FilterActionType; label: string }[] = [
	{ value: 'move', label: 'Move to folder' },
	{ value: 'copy', label: 'Copy to folder' },
	{ value: 'mark_read', label: 'Mark as read' },
	{ value: 'flag', label: 'Flag (star)' },
	{ value: 'forward', label: 'Redirect to' },
	{ value: 'forward_copy', label: 'Send a copy to' },
	{ value: 'reject', label: 'Reject with message' },
	{ value: 'discard', label: 'Delete (discard)' },
	{ value: 'stop', label: 'Stop processing more filters' }
];

export const ACTION_LABELS = Object.fromEntries(ACTIONS.map((a) => [a.value, a.label])) as Record<FilterActionType, string>;

export type ActionValueKind = 'folder' | 'email' | 'reason' | null;

export function actionValueKind(t: FilterActionType): ActionValueKind {
	if (t === 'move' || t === 'copy') return 'folder';
	if (t === 'forward' || t === 'forward_copy') return 'email';
	if (t === 'reject') return 'reason';
	return null;
}

export const SIZE_UNITS = [
	{ value: 'K', label: 'KB' },
	{ value: 'M', label: 'MB' },
	{ value: 'G', label: 'GB' },
	{ value: 'B', label: 'bytes' }
] as const;
/** `B` (bytes) is written without a suffix. */
export type SizeUnit = (typeof SIZE_UNITS)[number]['value'];

export const SIZE_RE = /^\d{1,9}[KMG]?$/i;

/** "500K" → {num: "500", unit: "K"}; "2048" → bytes; empty → KB. */
export function splitSize(v: string): { num: string; unit: SizeUnit } {
	const m = /^(\d*)\s*([KMG]?)/i.exec(v.trim());
	const suffix = (m?.[2] ?? '').toUpperCase() as SizeUnit;
	return { num: m?.[1] ?? '', unit: suffix || (v.trim() ? 'B' : 'K') };
}

export function joinSize(num: string, unit: SizeUnit): string {
	return `${num.trim()}${unit === 'B' ? '' : unit}`;
}

/** "10M" → "10 MB". */
export function formatSize(v: string): string {
	const { num, unit } = splitSize(v);
	const label = SIZE_UNITS.find((u) => u.value === unit)?.label ?? 'bytes';
	return `${num || '0'} ${label}`;
}

// ── Summaries ───────────────────────────────────────────────────────────────

export function conditionText(c: FilterCondition): string {
	const op = c.op === 'matches' ? 'matches' : OP_LABELS[c.op] ?? c.op;
	if (c.field === 'size') return `Size ${op} ${formatSize(c.value)}`;
	const field = c.field === 'header' ? `Header “${c.header ?? ''}”` : (FIELDS.find((f) => f.value === c.field)?.label ?? c.field);
	return `${field} ${op} “${c.value}”`;
}

export function actionText(a: FilterAction, folderName: (path: string) => string): string {
	switch (a.type) {
		case 'move':
			return `Move to ${folderName(a.value ?? '')}`;
		case 'copy':
			return `Copy to ${folderName(a.value ?? '')}`;
		case 'mark_read':
			return 'Mark as read';
		case 'flag':
			return 'Flag';
		case 'forward':
			return `Redirect to ${a.value ?? ''}`;
		case 'forward_copy':
			return `Send a copy to ${a.value ?? ''}`;
		case 'reject':
			return 'Reject';
		case 'discard':
			return 'Delete';
		case 'stop':
			return 'Stop';
		default:
			return a.type;
	}
}

/** "If Subject contains “invoice” → Move to Finance, Mark as read". */
export function filterSummary(f: MailFilter, folderName: (path: string) => string): string {
	const cond = f.conditions.length
		? `If ${f.conditions.map(conditionText).join(f.match === 'any' ? ' or ' : ' and ')}`
		: 'Every message';
	const acts = f.actions.map((a) => actionText(a, folderName)).join(', ');
	return `${cond} → ${acts || 'nothing'}`;
}

// ── Validation ──────────────────────────────────────────────────────────────

export function forwardCount(f: Pick<MailFilter, 'enabled' | 'actions'>): number {
	return f.enabled ? f.actions.filter((a) => a.type === 'forward' || a.type === 'forward_copy').length : 0;
}

export interface FilterErrors {
	name: string;
	conditions: string[];
	actions: string[];
	/** Problems with the filter as a whole (counts, combinations). */
	general: string[];
}

export function hasErrors(e: FilterErrors): boolean {
	return !!e.name || e.general.length > 0 || e.conditions.some(Boolean) || e.actions.some(Boolean);
}

const HEADER_NAME_RE = /^[A-Za-z0-9._-]{1,76}$/;
const NEWLINE_RE = /[\r\n]/;

/**
 * Check one filter as the server will. `otherForwards` = forward actions in
 * the other enabled filters (the mail server limits the total).
 */
export function validateFilter(f: MailFilter, limits: FilterLimits, ownEmail: string, otherForwards: number): FilterErrors {
	const e: FilterErrors = { name: '', conditions: f.conditions.map(() => ''), actions: f.actions.map(() => ''), general: [] };
	const name = f.name.trim();
	if (!name) e.name = 'Give the filter a name.';
	else if (name.length > 100) e.name = 'The name is too long (at most 100 characters).';
	else if (NEWLINE_RE.test(name)) e.name = 'The name must be one line.';

	if (f.conditions.length > limits.max_conditions) e.general.push(`A filter can have at most ${limits.max_conditions} conditions.`);
	f.conditions.forEach((c, i) => {
		if (c.field === 'header' && !HEADER_NAME_RE.test((c.header ?? '').trim())) {
			e.conditions[i] = (c.header ?? '').trim()
				? 'Header names use letters, digits, dashes, dots and underscores only.'
				: 'Enter the header name, e.g. List-Id.';
			return;
		}
		if (!opsFor(c.field).includes(c.op)) {
			e.conditions[i] = 'Choose how to compare.';
			return;
		}
		if (c.field === 'size') {
			if (!SIZE_RE.test(c.value)) e.conditions[i] = 'Enter a whole number (up to 9 digits).';
			return;
		}
		const v = c.value.trim();
		if (!v) e.conditions[i] = 'Enter the text to look for.';
		else if (v.length > limits.max_value_chars) e.conditions[i] = `Too long (at most ${limits.max_value_chars} characters).`;
		else if (NEWLINE_RE.test(v)) e.conditions[i] = 'The text must be one line.';
	});

	if (f.actions.length === 0) e.general.push('Add at least one action.');
	if (f.actions.length > limits.max_actions) e.general.push(`A filter can have at most ${limits.max_actions} actions.`);
	const types = f.actions.map((a) => a.type);
	if (types.filter((t) => t === 'move').length > 1) e.general.push('A message can be moved to one folder only (use “Copy to folder” for the others).');
	const delivering = types.filter((t) => t === 'move' || t === 'copy' || t === 'forward' || t === 'forward_copy').length > 0;
	const ending = types.filter((t) => t === 'reject' || t === 'discard');
	if (ending.length > 1) e.general.push('“Reject” and “Delete” cannot be combined.');
	else if (ending.length === 1 && delivering)
		e.general.push(`“${ACTION_LABELS[ending[0]!]}” cannot be combined with moving, copying or forwarding.`);
	f.actions.forEach((a, i) => {
		const kind = actionValueKind(a.type);
		const v = (a.value ?? '').trim();
		if (kind === 'folder' && !v) e.actions[i] = 'Choose a folder.';
		if (kind === 'reason' && v.length > limits.max_value_chars) e.actions[i] = `The message is too long (at most ${limits.max_value_chars} characters).`;
		if (kind === 'email') {
			if (!isValidEmail(v)) e.actions[i] = 'Enter a valid email address.';
			else if (ownEmail && sameAddress(v, ownEmail)) e.actions[i] = 'Forward to another address, not to this mailbox.';
		}
	});
	const total = otherForwards + forwardCount(f);
	if (total > limits.max_forwards)
		e.general.push(`Your filters can forward to at most ${limits.max_forwards} address${limits.max_forwards === 1 ? '' : 'es'} in total (enabled filters).`);
	return e;
}

/** A filter as the server should get it (trimmed; no stray fields). */
export function cleanFilter(f: MailFilter): MailFilter {
	const out: MailFilter = {
		name: f.name.trim(),
		enabled: f.enabled,
		match: f.match,
		conditions: f.conditions.map((c) => {
			const v = c.field === 'size' ? c.value.toUpperCase() : c.value.trim();
			return c.field === 'header' ? { field: c.field, op: c.op, value: v, header: (c.header ?? '').trim() } : { field: c.field, op: c.op, value: v };
		}),
		actions: f.actions.map((a) => {
			const kind = actionValueKind(a.type);
			if (!kind) return { type: a.type };
			if (kind === 'reason') return a.value?.trim() ? { type: a.type, value: a.value } : { type: a.type };
			return { type: a.type, value: (a.value ?? '').trim() };
		})
	};
	if (f.id) out.id = f.id;
	return out;
}

export function copyName(name: string): string {
	const suffix = ' (copy)';
	return name.slice(0, 100 - suffix.length) + suffix;
}
