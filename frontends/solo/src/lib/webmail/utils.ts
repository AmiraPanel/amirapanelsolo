/**
 * Pure helpers for Amira Webmail: addresses, dates, safe text linkification,
 * the sandboxed-iframe document, and reply/forward quoting.
 */
import {
	WEBMAIL_API,
	type FullMessage,
	type MailAddress,
	type SpecialUse,
	type WebmailFolder
} from '$lib/api/webmail';

/**
 * Placement for the webmail context menus. The anchor is the pointer, so
 * "below, starting at the pointer" looks the same as bits-ui's default
 * (right of it) — but with `side: 'bottom'` floating-ui's shift() works on
 * the horizontal axis and keeps the menu inside a phone-width viewport,
 * where neither the right nor the left side has room for it.
 */
export const MENU_PLACEMENT = { side: 'bottom', align: 'start', sideOffset: 2, collisionPadding: 8 } as const;

// ── Addresses ───────────────────────────────────────────────────────────────

export function displayName(a: MailAddress | null | undefined): string {
	if (!a) return '(unknown sender)';
	return a.name?.trim() || a.address || '(unknown)';
}

/** `Name <addr>` or `addr`. Plain text only — never feed to {@html}. */
export function formatAddress(a: MailAddress): string {
	const n = a.name?.trim();
	return n ? `${n} <${a.address}>` : a.address;
}

export function formatAddressList(list: MailAddress[] | null | undefined): string {
	return (list ?? []).map(formatAddress).join(', ');
}

export function initials(a: MailAddress | null | undefined): string {
	const src = a?.name?.trim() || a?.address?.split('@')[0] || '?';
	const words = src
		.replace(/["'()[\]<>]/g, '')
		.split(/[\s._-]+/)
		.filter(Boolean);
	if (words.length === 0) return '?';
	if (words.length === 1) return words[0]!.slice(0, 2).toUpperCase();
	return (words[0]![0]! + words[words.length - 1]![0]!).toUpperCase();
}

/** A stable hue (0-359) for an address, used for avatar backgrounds. */
export function avatarHue(seed: string | null | undefined): number {
	const s = (seed ?? '').toLowerCase();
	let h = 0;
	for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
	return h % 360;
}

const EMAIL_RE = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[^\s@<>()[\]\\,;:"]+$/;

export function isValidEmail(s: string): boolean {
	return EMAIL_RE.test(s.trim()) && !/[\r\n]/.test(s);
}

/** Parse one `Name <addr>` / `"Name" <addr>` / `addr` token. */
export function parseAddress(token: string): MailAddress | null {
	const t = token.trim().replace(/[\r\n]/g, '');
	if (!t) return null;
	const m = t.match(/^\s*"?([^"<]*?)"?\s*<([^>]+)>\s*$/);
	if (m) {
		const address = m[2]!.trim();
		const name = m[1]!.trim();
		return { name: name || null, address };
	}
	return { name: null, address: t.replace(/^mailto:/i, '') };
}

/** Split a pasted list on , ; or newlines (quotes respected). */
export function parseAddressList(input: string): MailAddress[] {
	const out: MailAddress[] = [];
	let cur = '';
	let quoted = false;
	let angle = false;
	for (const ch of input) {
		if (ch === '"') quoted = !quoted;
		if (ch === '<') angle = true;
		if (ch === '>') angle = false;
		if (!quoted && !angle && (ch === ',' || ch === ';' || ch === '\n')) {
			const a = parseAddress(cur);
			if (a) out.push(a);
			cur = '';
			continue;
		}
		cur += ch;
	}
	const a = parseAddress(cur);
	if (a) out.push(a);
	return out;
}

export function sameAddress(a: string, b: string): boolean {
	return a.trim().toLowerCase() === b.trim().toLowerCase();
}

/** Remove duplicates and the given addresses (case-insensitive). */
export function dedupeAddresses(list: MailAddress[], exclude: string[] = []): MailAddress[] {
	const seen = new Set(exclude.map((e) => e.toLowerCase()));
	const out: MailAddress[] = [];
	for (const a of list) {
		const k = a.address.toLowerCase();
		if (!k || seen.has(k)) continue;
		seen.add(k);
		out.push(a);
	}
	return out;
}

// ── Dates ───────────────────────────────────────────────────────────────────

function parseDate(iso: string | null | undefined): Date | null {
	if (!iso) return null;
	const d = new Date(iso);
	return Number.isNaN(d.getTime()) ? null : d;
}

/** Compact list date: time today, "Mon" this week, "Oct 3" this year, else "3/10/24". */
export function listDate(iso: string | null | undefined, now = new Date()): string {
	const d = parseDate(iso);
	if (!d) return '';
	const sameDay = d.toDateString() === now.toDateString();
	if (sameDay) return d.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
	const diffDays = (now.getTime() - d.getTime()) / 864e5;
	if (diffDays >= 0 && diffDays < 6) return d.toLocaleDateString(undefined, { weekday: 'short' });
	if (d.getFullYear() === now.getFullYear()) return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
	return d.toLocaleDateString(undefined, { year: '2-digit', month: 'numeric', day: 'numeric' });
}

export function fullDate(iso: string | null | undefined): string {
	const d = parseDate(iso);
	if (!d) return '';
	return d.toLocaleString(undefined, {
		weekday: 'short',
		year: 'numeric',
		month: 'short',
		day: 'numeric',
		hour: 'numeric',
		minute: '2-digit'
	});
}

const rtf = typeof Intl !== 'undefined' && 'RelativeTimeFormat' in Intl ? new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' }) : null;

/** "5 minutes ago", "yesterday", "3 weeks ago". */
export function relativeDate(iso: string | null | undefined, now = new Date()): string {
	const d = parseDate(iso);
	if (!d || !rtf) return '';
	const sec = Math.round((d.getTime() - now.getTime()) / 1000);
	const abs = Math.abs(sec);
	if (abs < 45) return 'just now';
	const units: [Intl.RelativeTimeFormatUnit, number][] = [
		['minute', 60],
		['hour', 3600],
		['day', 86400],
		['week', 604800],
		['month', 2629800],
		['year', 31557600]
	];
	let unit: Intl.RelativeTimeFormatUnit = 'minute';
	let div = 60;
	for (const [u, s] of units) {
		if (abs >= s) {
			unit = u;
			div = s;
		}
	}
	return rtf.format(Math.round(sec / div), unit);
}

// ── Safe text rendering ─────────────────────────────────────────────────────

export type TextSegment = { kind: 'text'; value: string } | { kind: 'link'; value: string; href: string };

const URL_RE = /\b((?:https?:\/\/|www\.)[^\s<>"'`]+)/gi;

/**
 * Split plain text into text and link segments. Only http(s) links are made
 * clickable; the caller renders segments as text nodes and `<a>` elements
 * (never as HTML), so nothing in the text can become markup.
 */
export function linkify(text: string): TextSegment[] {
	const out: TextSegment[] = [];
	let last = 0;
	for (const m of text.matchAll(URL_RE)) {
		let raw = m[0];
		// Trailing punctuation usually belongs to the sentence.
		const trail = raw.match(/[).,;:!?\]]+$/);
		if (trail) raw = raw.slice(0, -trail[0].length);
		const start = m.index ?? 0;
		if (start > last) out.push({ kind: 'text', value: text.slice(last, start) });
		const href = raw.toLowerCase().startsWith('www.') ? `https://${raw}` : raw;
		try {
			const u = new URL(href);
			if (u.protocol === 'http:' || u.protocol === 'https:') out.push({ kind: 'link', value: raw, href: u.href });
			else out.push({ kind: 'text', value: raw });
		} catch {
			out.push({ kind: 'text', value: raw });
		}
		last = start + raw.length;
	}
	if (last < text.length) out.push({ kind: 'text', value: text.slice(last) });
	return out;
}

export function escapeHtml(s: string): string {
	return s
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;')
		.replace(/'/g, '&#39;');
}

/** Plain text → simple HTML paragraphs (escaped). */
export function textToHtml(text: string): string {
	return text
		.replace(/\r\n/g, '\n')
		.split(/\n{2,}/)
		.map((p) => `<p>${escapeHtml(p).replace(/\n/g, '<br>')}</p>`)
		.join('');
}

/** Visible text of an HTML string via an inert DOMParser document (no scripts run, nothing loads). */
export function htmlToText(html: string): string {
	if (typeof DOMParser === 'undefined') return html.replace(/<[^>]+>/g, '');
	const doc = new DOMParser().parseFromString(html, 'text/html');
	doc.querySelectorAll('br').forEach((br) => br.replaceWith('\n'));
	doc.querySelectorAll('p, div, li, tr, h1, h2, h3, h4, h5, h6, blockquote').forEach((el) => el.append('\n'));
	return (doc.body.textContent ?? '').replace(/\n{3,}/g, '\n\n').trim();
}

// ── HTML mail in a sandboxed iframe ─────────────────────────────────────────

const DROP_TAGS = ['script', 'iframe', 'frame', 'frameset', 'object', 'embed', 'applet', 'base', 'meta', 'link', 'form', 'noscript', 'template', 'portal'];

/**
 * Defense in depth on top of the server's ammonia pass. Parses into an inert
 * document (DOMParser: no script execution, no resource loads), drops active
 * elements and event-handler attributes, and makes every link open in a new
 * tab without a referrer. Returns the body markup plus any <style> blocks.
 */
export function hardenMailHtml(html: string): { doc: Document; body: string; styled: boolean } {
	const doc = new DOMParser().parseFromString(html, 'text/html');
	doc.querySelectorAll(DROP_TAGS.join(',')).forEach((el) => el.remove());
	doc.querySelectorAll('*').forEach((el) => {
		for (const attr of Array.from(el.attributes)) {
			const name = attr.name.toLowerCase();
			const val = attr.value.trim().toLowerCase().replace(/[\s\u0000-\u001f]+/g, '');
			if (name.startsWith('on') || name === 'formaction' || name === 'srcdoc') el.removeAttribute(attr.name);
			else if (['href', 'src', 'action', 'background', 'xlink:href', 'poster'].includes(name)) {
				if (val.startsWith('javascript:') || val.startsWith('vbscript:') || (val.startsWith('data:') && !val.startsWith('data:image/'))) {
					el.removeAttribute(attr.name);
				}
			}
		}
	});
	doc.querySelectorAll('a').forEach((a) => {
		a.setAttribute('target', '_blank');
		a.setAttribute('rel', 'noopener noreferrer');
	});
	markBlockedImages(doc);
	const styled = hasSenderBackground(doc);
	const styles = Array.from(doc.querySelectorAll('style'))
		.map((s) => s.outerHTML)
		.join('');
	doc.querySelectorAll('style').forEach((s) => s.remove());
	return { doc, body: styles + doc.body.innerHTML, styled };
}

/** The server's stand-in for a blocked remote image (1×1 transparent GIF, sanitize.rs). */
export const BLOCKED_IMAGE_PREFIX = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP';

/**
 * A blocked image is a 1×1 GIF: with the frame's `height:auto` it would grow
 * into a square as wide as the mail's layout and push the text away. Keep
 * the sender's declared proportions instead (or a short strip), shown as a
 * faint placeholder.
 */
function markBlockedImages(doc: Document) {
	doc.querySelectorAll<HTMLImageElement>('img[src]').forEach((img) => {
		if (!(img.getAttribute('src') ?? '').startsWith(BLOCKED_IMAGE_PREFIX)) return;
		img.setAttribute('data-wm-blocked', '');
		const w = parseInt(img.getAttribute('width') ?? '', 10);
		const h = parseInt(img.getAttribute('height') ?? '', 10);
		const ratio = w > 0 && h > 0 ? `${w} / ${h}` : '6 / 1';
		img.style.setProperty('aspect-ratio', ratio);
		if (!(w > 0 && h > 0)) img.style.setProperty('max-height', '48px');
	});
}

/** A background declaration that actually paints something. */
const PAINTED_BG = /background(?:-color|-image)?\s*:\s*(?!\s*(?:none|transparent|inherit|initial|unset)\s*(?:!important\s*)?(?:[;}"']|$))[^;}]/i;

/**
 * Did the sender design this mail with its own backgrounds (newsletters,
 * receipts)? Any `bgcolor` / `background` attribute or a painted
 * `background*` style, inline or in a <style> block. Such mail keeps its
 * light design in dark mode; everything else can be shown dark.
 */
export function hasSenderBackground(doc: Document): boolean {
	if (doc.querySelector('[bgcolor], [background]')) return true;
	for (const el of Array.from(doc.querySelectorAll('[style]'))) {
		if (PAINTED_BG.test(el.getAttribute('style') ?? '')) return true;
	}
	for (const st of Array.from(doc.querySelectorAll('style'))) {
		if (PAINTED_BG.test(st.textContent ?? '')) return true;
	}
	return false;
}

// ── Dark mode colour adaptation (simple mail only) ──────────────────────────

const NAMED_COLORS: Record<string, [number, number, number]> = {
	black: [0, 0, 0],
	windowtext: [0, 0, 0],
	navy: [0, 0, 128],
	darkblue: [0, 0, 139],
	mediumblue: [0, 0, 205],
	blue: [0, 0, 255],
	midnightblue: [25, 25, 112],
	maroon: [128, 0, 0],
	darkred: [139, 0, 0],
	red: [255, 0, 0],
	brown: [165, 42, 42],
	purple: [128, 0, 128],
	indigo: [75, 0, 130],
	green: [0, 128, 0],
	darkgreen: [0, 100, 0],
	teal: [0, 128, 128],
	olive: [128, 128, 0],
	gray: [128, 128, 128],
	grey: [128, 128, 128],
	dimgray: [105, 105, 105],
	dimgrey: [105, 105, 105],
	darkslategray: [47, 79, 79],
	darkslategrey: [47, 79, 79],
	darkgray: [169, 169, 169],
	darkgrey: [169, 169, 169]
};

export function parseCssColor(value: string): [number, number, number] | null {
	const v = value.trim().toLowerCase();
	if (NAMED_COLORS[v]) return NAMED_COLORS[v]!;
	let m = v.match(/^#([0-9a-f]{3,8})$/);
	if (m) {
		let h = m[1]!;
		if (h.length === 3 || h.length === 4) h = h.slice(0, 3).replace(/./g, (c) => c + c);
		else if (h.length === 8) h = h.slice(0, 6);
		else if (h.length !== 6) return null;
		return [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16)];
	}
	m = v.match(/^rgba?\(\s*([\d.]+%?)[\s,]+([\d.]+%?)[\s,]+([\d.]+%?)/);
	if (m) {
		const ch = (x: string) => Math.max(0, Math.min(255, x.endsWith('%') ? (parseFloat(x) * 255) / 100 : parseFloat(x)));
		return [ch(m[1]!), ch(m[2]!), ch(m[3]!)];
	}
	return null;
}

function luminance([r, g, b]: [number, number, number]): number {
	const lin = (c: number) => {
		const s = c / 255;
		return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
	};
	return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

/**
 * A text colour readable on a dark background: dark colours get their
 * lightness flipped (hue kept, so red stays red), light ones are kept.
 * Returns null when the colour can stay (or cannot be parsed).
 */
export function lightenForDark(value: string): string | null {
	const rgb = parseCssColor(value);
	if (!rgb || luminance(rgb) >= 0.3) return null;
	const [r, g, b] = rgb.map((c) => c / 255) as [number, number, number];
	const max = Math.max(r, g, b);
	const min = Math.min(r, g, b);
	const l = (max + min) / 2;
	const d = max - min;
	let h = 0;
	let sat = 0;
	if (d > 0) {
		sat = d / (1 - Math.abs(2 * l - 1));
		if (max === r) h = ((g - b) / d) % 6;
		else if (max === g) h = (b - r) / d + 2;
		else h = (r - g) / d + 4;
		h *= 60;
		if (h < 0) h += 360;
	}
	const grey = sat < 0.12;
	const nl = grey ? Math.min(0.92, Math.max(0.78, 1 - l)) : Math.max(0.7, 1 - l);
	// Hex, not hsl(): legacy attributes (`<font color>`) only parse simple colours.
	return hslToHex(h, Math.min(sat, 0.85), nl);
}

function hslToHex(h: number, s: number, l: number): string {
	const c = (1 - Math.abs(2 * l - 1)) * s;
	const x = c * (1 - Math.abs(((h / 60) % 2) - 1));
	const m = l - c / 2;
	const [r, g, b] =
		h < 60 ? [c, x, 0] : h < 120 ? [x, c, 0] : h < 180 ? [0, c, x] : h < 240 ? [0, x, c] : h < 300 ? [x, 0, c] : [c, 0, x];
	const hex = (v: number) =>
		Math.round((v + m) * 255)
			.toString(16)
			.padStart(2, '0');
	return `#${hex(r)}${hex(g)}${hex(b)}`;
}

const CSS_COLOR_DECL = /(^|[{;\s])(color\s*:\s*)([^;}!]+?)(\s*(?:!important)?\s*)(?=[;}]|$)/gi;

function adaptCssText(css: string): string {
	return css.replace(CSS_COLOR_DECL, (all, pre: string, prop: string, val: string, imp: string) => {
		const next = lightenForDark(val);
		return next ? `${pre}${prop}${next}${imp}` : all;
	});
}

/**
 * Rewrites dark text colours set by the sender (`<font color>`, inline
 * `color:` and <style> rules) so a mail without its own backgrounds reads
 * well on the dark frame. Works on an inert DOMParser document.
 */
export function adaptColorsForDark(bodyHtml: string): string {
	const doc = new DOMParser().parseFromString(`<body>${bodyHtml}</body>`, 'text/html');
	doc.querySelectorAll('[color]').forEach((el) => {
		const next = lightenForDark(el.getAttribute('color') ?? '');
		if (next) el.setAttribute('color', next);
	});
	doc.querySelectorAll('[style]').forEach((el) => {
		const style = el.getAttribute('style') ?? '';
		if (/(^|[;\s])color\s*:/i.test(style)) el.setAttribute('style', adaptCssText(style));
	});
	doc.querySelectorAll('style').forEach((st) => {
		st.textContent = adaptCssText(st.textContent ?? '');
	});
	// <style> blocks that DOMParser moved into <head> belong to the body markup we return.
	const headStyles = Array.from(doc.head.querySelectorAll('style'))
		.map((st) => st.outerHTML)
		.join('');
	return headStyles + doc.body.innerHTML;
}

function blobToDataUrl(blob: Blob): Promise<string> {
	return new Promise((resolve, reject) => {
		const r = new FileReader();
		r.onload = () => resolve(String(r.result));
		r.onerror = () => reject(r.error);
		r.readAsDataURL(blob);
	});
}

const INLINE_IMAGE_TYPES = /^image\/(png|jpe?g|gif|webp)$/i;

/**
 * Inline (cid:) images point at our own attachment endpoint. The sandboxed
 * iframe has an opaque origin, so the browser would not send the SameSite=Strict
 * session cookie with those requests; fetch them here (with the cookie) and
 * embed them as data: URLs instead. Bounded in count and total size.
 */
export async function inlineSameOriginImages(html: string, maxImages = 30, maxBytes = 15 * 1024 * 1024): Promise<string> {
	if (!html.includes(`${WEBMAIL_API}/messages/`)) return html;
	const doc = new DOMParser().parseFromString(html, 'text/html');
	const origin = window.location.origin;
	const imgs = Array.from(doc.querySelectorAll('img[src]')).filter((img) => {
		const src = img.getAttribute('src') ?? '';
		return src.startsWith(`${WEBMAIL_API}/messages/`) || src.startsWith(`${origin}${WEBMAIL_API}/messages/`);
	});
	if (imgs.length === 0) return html;
	let budget = maxBytes;
	await Promise.all(
		imgs.slice(0, maxImages).map(async (img) => {
			try {
				const res = await fetch(img.getAttribute('src')!, { credentials: 'include' });
				if (!res.ok) return;
				const blob = await res.blob();
				if (!INLINE_IMAGE_TYPES.test(blob.type) || blob.size > budget) return;
				budget -= blob.size;
				img.setAttribute('src', await blobToDataUrl(blob));
			} catch {
				// leave the image broken
			}
		})
	);
	return doc.body.innerHTML;
}

/**
 * The full srcdoc for the sandboxed message frame. The CSP allows nothing but
 * inline styles, data: images (inlined cid: parts) and same-origin images —
 * remote images only ever arrive as the server's signed image-proxy URLs, so
 * no third-party host is reachable from a mail. `<base target=_blank>` +
 * `referrer` no-referrer make links open in a new tab without leaking the
 * webmail URL.
 */
const LAO = /[\u0E80-\u0EFF]/;
const LAO_FONT_FILES: [number, string][] = [
	[400, 'Regular'],
	[700, 'Bold']
];
let laoFontCss: Promise<string> | null = null;

/**
 * @font-face rules for Phetsarath Lao as data: URLs, for the message
 * iframe: it has an opaque origin and a `font-src data:` policy, so it
 * cannot load /fonts itself. Fetched once, and only for mail with Lao text.
 */
export function laoFontFaces(html: string): Promise<string> {
	if (!LAO.test(html)) return Promise.resolve('');
	laoFontCss ??= Promise.all(
		LAO_FONT_FILES.map(async ([weight, name]) => {
			const res = await fetch(`/fonts/phetsarath-lao/phetsarath-lao-${name}.woff2`);
			if (!res.ok) return '';
			const bytes = new Uint8Array(await res.arrayBuffer());
			let bin = '';
			for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
			return `@font-face{font-family:'Phetsarath Lao';font-weight:${weight};font-display:swap;src:url(data:font/woff2;base64,${btoa(bin)}) format('woff2');unicode-range:U+0E80-0EFF}`;
		})
	)
		.then((rules) => rules.join(''))
		.catch(() => {
			laoFontCss = null;
			return '';
		});
	return laoFontCss;
}

/**
 * Frame themes: `light` = the mail as designed (white page); `dark` = dark
 * page for mail without its own backgrounds (text colours already adapted
 * by `adaptColorsForDark`); `invert` = the "View in dark" fallback for
 * designed mail — the page is inverted and images are inverted back.
 */
export type FrameTheme = 'light' | 'dark' | 'invert';

const FRAME_THEME_CSS: Record<FrameTheme, string> = {
	light: `html{background:#fff;color:#1f2937}
blockquote{border-left-color:#d1d5db;color:#4b5563}
a{color:#1565c0}`,
	dark: `html{background:oklch(0.18 0.04 260.8);color:#e2e8f0}
blockquote{border-left-color:#475569;color:#a7b4c8}
a{color:#7cc4fa}
hr{border-color:#334155}`,
	invert: `html{background:#000;color:#1f2937}
body{background:#fff;min-height:100vh;box-sizing:border-box;filter:invert(1) hue-rotate(180deg)}
img,picture,video,svg,[background],[style*="background-image"],[style*="background:url"],[style*="background: url"]{filter:invert(1) hue-rotate(180deg)}
blockquote{border-left-color:#d1d5db;color:#4b5563}
a{color:#1565c0}`
};

export function buildSrcdoc(
	bodyHtml: string,
	opts: { origin: string; fontFaces?: string; theme?: FrameTheme }
): string {
	const theme = opts.theme ?? 'light';
	const csp = `default-src 'none'; img-src data: ${opts.origin}; style-src 'unsafe-inline'; font-src data:`;
	return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${escapeHtml(csp)}"><meta name="referrer" content="no-referrer"><meta name="color-scheme" content="${theme === 'dark' ? 'dark' : 'light'}"><base target="_blank"><style>${opts.fontFaces ?? ''}
body{margin:0;padding:16px 20px;font:14px/1.55 "Phetsarath Lao",system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;word-wrap:break-word;overflow-wrap:anywhere}
img{max-width:100%;height:auto;font-size:12px;color:#6b7280}
img[data-wm-blocked]{background:rgba(127,127,127,.14);border-radius:2px}
table{max-width:100%}
pre{white-space:pre-wrap}
blockquote{margin:0 0 0 .5em;padding-left:.75em;border-left:3px solid}
${FRAME_THEME_CSS[theme]}
</style></head><body>${bodyHtml}</body></html>`;
}

// ── Reply / forward ─────────────────────────────────────────────────────────

export function replySubject(s: string | null | undefined): string {
	const subj = (s ?? '').trim();
	return /^(re|aw|sv)\s*:/i.test(subj) ? subj : `Re: ${subj}`;
}

export function forwardSubject(s: string | null | undefined): string {
	const subj = (s ?? '').trim();
	return /^(fwd?|wg)\s*:/i.test(subj) ? subj : `Fwd: ${subj}`;
}

/** The original's body as editor-safe HTML (TipTap re-parses it into its schema). */
export function originalBodyHtml(m: FullMessage): string {
	if (m.html) {
		const { doc } = hardenMailHtml(m.html);
		doc.querySelectorAll('img, style, title').forEach((el) => el.remove());
		return doc.body.innerHTML;
	}
	return textToHtml(m.text ?? '');
}

export function quoteHeaderHtml(m: FullMessage): string {
	const when = fullDate(m.date);
	const who = m.from ? formatAddress(m.from) : 'someone';
	return `<p>On ${escapeHtml(when)}, ${escapeHtml(who)} wrote:</p>`;
}

export function forwardHeaderHtml(m: FullMessage): string {
	const lines = [
		'---------- Forwarded message ---------',
		`From: ${m.from ? formatAddress(m.from) : ''}`,
		`Date: ${fullDate(m.date)}`,
		`Subject: ${m.subject ?? ''}`,
		`To: ${formatAddressList(m.to)}`
	];
	if (m.cc?.length) lines.push(`Cc: ${formatAddressList(m.cc)}`);
	return `<p>${lines.map(escapeHtml).join('<br>')}</p>`;
}

/** dataTransfer type for dragging messages onto folders: JSON `{items: MsgRef[]}`. */
export const DRAG_TYPE = 'application/x-amira-mail';

// ── Folders ─────────────────────────────────────────────────────────────────

const SPECIAL_ORDER: Record<SpecialUse, number> = { inbox: 0, drafts: 1, sent: 2, archive: 3, junk: 4, trash: 5 };

export interface FolderNode extends WebmailFolder {
	depth: number;
}

/** Special folders first (fixed order), then the rest as a depth-first tree. */
export function folderTree(folders: WebmailFolder[]): FolderNode[] {
	const special = folders
		.filter((f) => f.special_use)
		.sort((a, b) => SPECIAL_ORDER[a.special_use!] - SPECIAL_ORDER[b.special_use!])
		.map((f) => ({ ...f, depth: 0 }));
	const rest = folders.filter((f) => !f.special_use);
	const byParent = new Map<string, WebmailFolder[]>();
	const paths = new Set(folders.map((f) => f.path));
	for (const f of rest) {
		const key = f.parent && paths.has(f.parent) ? f.parent : '';
		const list = byParent.get(key) ?? [];
		list.push(f);
		byParent.set(key, list);
	}
	const out: FolderNode[] = [...special];
	const walk = (key: string, depth: number) => {
		for (const f of (byParent.get(key) ?? []).sort((a, b) => a.name.localeCompare(b.name))) {
			out.push({ ...f, depth });
			walk(f.path, depth + 1);
		}
	};
	walk('', 0);
	// Children of special folders (e.g. INBOX/Projects)
	for (const s of special) walk(s.path, 1);
	return out.filter((f, i, arr) => arr.findIndex((x) => x.path === f.path) === i);
}

export function folderLabel(f: Pick<WebmailFolder, 'name' | 'special_use'>): string {
	switch (f.special_use) {
		case 'inbox':
			return 'Inbox';
		case 'sent':
			return 'Sent';
		case 'drafts':
			return 'Drafts';
		case 'trash':
			return 'Trash';
		case 'junk':
			return 'Junk';
		case 'archive':
			return 'Archive';
		default:
			return f.name;
	}
}

/** First https link (preferred) or mailto in a List-Unsubscribe header. */
export function unsubscribeTarget(header: string | null | undefined): { kind: 'url' | 'mailto'; href: string } | null {
	if (!header) return null;
	const items = Array.from(header.matchAll(/<([^>]+)>/g)).map((m) => m[1]!.trim());
	if (items.length === 0) items.push(header.trim());
	for (const it of items) {
		try {
			const u = new URL(it);
			if (u.protocol === 'https:') return { kind: 'url', href: u.href };
		} catch {
			// next
		}
	}
	const mailto = items.find((it) => it.toLowerCase().startsWith('mailto:'));
	return mailto ? { kind: 'mailto', href: mailto } : null;
}

// ── Sessions ────────────────────────────────────────────────────────────────

export interface UserAgentInfo {
	browser: string;
	os: string;
	device: 'desktop' | 'mobile' | 'tablet';
	/** "Chrome on Windows". */
	label: string;
}

/** A readable device / browser from a User-Agent string (best effort). */
export function parseUserAgent(ua: string | null | undefined): UserAgentInfo {
	const s = ua ?? '';
	const browser = /Edg(e|A|iOS)?\//.test(s)
		? 'Edge'
		: /OPR\/|Opera/.test(s)
			? 'Opera'
			: /SamsungBrowser\//.test(s)
				? 'Samsung Internet'
				: /Firefox\/|FxiOS\//.test(s)
					? 'Firefox'
					: /CriOS\/|Chrome\/|Chromium\//.test(s)
						? 'Chrome'
						: /Safari\//.test(s) && /Version\//.test(s)
							? 'Safari'
							: s
								? (s.split(/[\s/]/)[0] ?? 'Unknown browser')
								: 'Unknown browser';
	const os = /iPhone|iPod/.test(s)
		? 'iPhone'
		: /iPad/.test(s)
			? 'iPad'
			: /Android/.test(s)
				? 'Android'
				: /Windows/.test(s)
					? 'Windows'
					: /CrOS/.test(s)
						? 'ChromeOS'
						: /Mac OS X|Macintosh/.test(s)
							? 'macOS'
							: /Linux/.test(s)
								? 'Linux'
								: '';
	const device: UserAgentInfo['device'] =
		/iPad|Tablet/.test(s) || (/Android/.test(s) && !/Mobile/.test(s)) ? 'tablet' : /Mobi|iPhone|iPod|Android/.test(s) ? 'mobile' : 'desktop';
	return { browser, os, device, label: os ? `${browser} on ${os}` : browser };
}

// ── Message identity ────────────────────────────────────────────────────────

/** A message is a folder + UID: UIDs repeat across folders (search results span several). */
export interface MsgRef {
	folder: string;
	uid: number;
}

/** Stable string key for a message (selection sets, keyed lists, data attributes). */
export function msgKey(folder: string, uid: number): string {
	return `${uid}\n${folder}`;
}

export function refOfKey(key: string): MsgRef {
	const i = key.indexOf('\n');
	return { uid: Number(key.slice(0, i)), folder: key.slice(i + 1) };
}

/** Group refs by folder (one API call per folder). */
export function groupByFolder(refs: MsgRef[]): Map<string, number[]> {
	const out = new Map<string, number[]>();
	for (const r of refs) {
		const list = out.get(r.folder) ?? [];
		list.push(r.uid);
		out.set(r.folder, list);
	}
	return out;
}
