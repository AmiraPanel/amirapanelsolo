/**
 * A `?redirect=` value reduced to a same-origin path, or `/`.
 *
 * A prefix test (`startsWith('/') && !startsWith('//')`) let `/\evil.example`
 * through: browsers read a backslash as a slash, so the link went to
 * `//evil.example` (another site). Tabs and newlines are dropped by the URL
 * parser the same way. The value is parsed against this page's origin and
 * only a result on the same origin is kept (path, query and fragment).
 */
export function safeRedirect(raw: string | null | undefined, refuse: string[] = []): string {
	const value = raw ?? '';
	if (!value.startsWith('/') || /[\\\u0000-\u001f]/.test(value)) return '/';
	let url: URL;
	try {
		url = new URL(value, window.location.origin);
	} catch {
		return '/';
	}
	if (url.origin !== window.location.origin) return '/';
	const path = url.pathname + url.search + url.hash;
	if (!path.startsWith('/') || path.startsWith('//')) return '/';
	if (refuse.some((p) => url.pathname === p || url.pathname.startsWith(`${p}/`) || url.pathname.startsWith(p))) {
		return '/';
	}
	return path;
}
