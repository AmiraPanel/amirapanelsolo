/**
 * How a mailbox's storage is shown. `quota_mb` null or 0 means unlimited (no
 * Dovecot quota rule; cPanel imports keep cPanel's unlimited mailboxes) — it
 * used to be shown as 250 MB, and the edit dialog pre-filled 500 MB, so a
 * save turned an unlimited mailbox into a limited one.
 */
export interface MailboxQuotaView {
	unlimited: boolean;
	/** Used space, e.g. "120 MB" or "1.5 GB". */
	used: string;
	/** "Unlimited" or the limit, e.g. "500 MB". */
	limit: string;
	/** Percent of the limit used (0 when unlimited). */
	pct: number;
}

export function formatStorage(mb: number): string {
	if (mb >= 1024) return `${(mb / 1024).toFixed(1)} GB`;
	return `${mb} MB`;
}

export function mailboxQuotaView(
	quotaMb: number | null | undefined,
	usedMb: number | null | undefined
): MailboxQuotaView {
	const quota = quotaMb ?? 0;
	const used = usedMb ?? 0;
	const unlimited = quota <= 0;
	return {
		unlimited,
		used: formatStorage(used),
		limit: unlimited ? 'Unlimited' : formatStorage(quota),
		pct: unlimited ? 0 : Math.min(100, Math.round((used / quota) * 100))
	};
}

/** The edit dialog's quota field for an existing mailbox ("0" = unlimited). */
export function quotaFormValue(quotaMb: number | null | undefined): string {
	return String(quotaMb && quotaMb > 0 ? quotaMb : 0);
}
